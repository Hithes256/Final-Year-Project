# Threshold calibration (n=38)

Threshold-free ranking quality: **Spearman rho(score, true level) = 0.998** (1.0 = scores order documents exactly like the labels).

| thresholds | accuracy | macro-F1 | within-one | under-estimated | PQC-required-but-not-routed |
|---|---|---|---|---|---|
| default (30, 60, 80) (all docs) | 0.974 | 0.975 | 1.000 | 0.026 | 0.000 |
| **5-fold cross-validated** (fit on train folds, scored on held-out) | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 |
| fitted on ALL data (0, 31, 61) (optimistic: not held-out) | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 |

Cut-offs chosen on each training fold: [[0, 31, 61], [0, 31, 61], [0, 31, 61], [0, 31, 61], [0, 31, 61]]

Score ranges per true level: LOW: 0–0; MEDIUM: 8–31; HIGH: 61–61; CRITICAL: 81–81

> Caveat: the shipped benchmark is small, hand-authored and made of SHORT documents; the fitted cut-offs depend on document length (more pages → more distinct rules fire → higher scores). Use this script on a labelled sample of REAL judgments before adopting any cut-offs; config.py is not modified by this tool.