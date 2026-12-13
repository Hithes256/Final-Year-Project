"""Run the complete offline evaluation suite and write structured reports to evaluation/results/.

    python -m evaluation.run_all
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation import (
    benchmark_encryption,
    build_labeled_dataset,
    build_unseen_dataset,
    calibrate_thresholds,
    compare_approaches,
    evaluate_classification,
    evaluate_metadata,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", default=os.path.join(HERE, "data", "labeled", "labels.csv"))
    ap.add_argument("--pdf-dir", default=os.path.join(HERE, "data", "labeled", "pdfs"))
    ap.add_argument("--name", default="synthetic")
    ap.add_argument("--modes", default="rules,regex")
    ap.add_argument("--skip-benchmark", action="store_true")
    a = ap.parse_args(argv)

    out = os.path.join(HERE, "results", a.name)
    if not os.path.exists(a.labels) and a.name == "synthetic":
        build_labeled_dataset.build()

    modes = [m.strip() for m in a.modes.split(",") if m.strip()]
    for mode in modes:
        evaluate_classification.main(["--labels", a.labels, "--pdf-dir", a.pdf_dir, "--out", out, "--modes", mode])
        evaluate_metadata.main([
            "--labels", a.labels, "--out", out, "--mode", mode,
            "--predictions", os.path.join(out, f"predictions_{mode}.jsonl"),
        ])

    first = modes[0]
    calibrate_thresholds.main([
        "--labels", a.labels,
        "--predictions", os.path.join(out, f"predictions_{first}.jsonl"),
        "--out", out,
    ])

    compare_approaches.main([
        "--labels", a.labels,
        "--pdf-dir", a.pdf_dir,
        "--out", os.path.join(HERE, "results", "comparison"),
        "--approaches", "regex,rules,rules_noguard",
        "--repeats", "3",
    ])

    # Supplemental unseen synthetic evaluation (strictly separate from the 38-doc benchmark)
    unseen_labels = build_unseen_dataset.build()
    unseen_dir = os.path.dirname(unseen_labels)
    evaluate_classification.main([
        "--labels", unseen_labels,
        "--pdf-dir", os.path.join(unseen_dir, "pdfs"),
        "--out", os.path.join(HERE, "results", "unseen_synthetic"),
        "--modes", "rules,regex",
    ])

    if not a.skip_benchmark:
        benchmark_encryption.main(["--out", os.path.join(HERE, "results", "encryption")])

    print(f"\nAll evaluation results written under {os.path.join(HERE, 'results')}")


if __name__ == "__main__":
    main()
