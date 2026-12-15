# Stage 3 cleaning sensitivity — completed experiment

All three input SHA-256 digests were verified against the pinned training data. The matched study uses five outer and four inner source-disjoint folds, the same 300-tree RF and augmentation, and identical calibration and test populations. The historical rule excludes 16 benign sources (450 of 3560 benign blocks) only from training fits. Round 3 was not used. The first two pairs were preserved from the earlier verified checkpoint; the remaining three were executed on the same pinned inputs and versions. Every unfiltered fold reproduces the archived results.

| Metric | Unfiltered | Filtered training only |
|---|---:|---:|
| Feasible inner calibration folds | 5/5 | 0/5 |
| TP / TN / FP / FN | 251 / 3428 / 132 / 1593 | 0 / 3560 / 0 / 1844 |
| Precision | 0.65535 | 0 |
| Recall | 0.13612 | 0 |
| F1 | 0.22542 | 0 |
| FPR | 0.03708 | 0 |
| Mean outer-fold ROC-AUC | 0.90700 | 0.91422 |

No threshold in the fixed 0.05–0.95 grid met the inner FPR target for filtered training, so all five folds used the explicit no-alert fallback (threshold above one). Zero FPR is therefore not a success. The filtered model's mean ROC-AUC is slightly higher; the experiment identifies operating-point feasibility, not a degradation in ranking. Two unfiltered outer folds also exceeded the 5% target despite feasible inner calibration. This is a training-only sensitivity test with a common evaluation population, not a reconstruction of the historical filtered-population study. It does not prove that exclusions alone explain all earlier reported performance differences.

Reproduce: `python tools/cleaning_sensitivity.py /path/to/pinned-upstream.zip /path/to/new-results.json`. The runner writes a checkpoint after each paired fold; the full run was completed by resuming the earlier checkpoint with the same algorithm. Original partial and historical outputs remain unchanged. See [full results](../results/stage3_cleaning_sensitivity.json).

No packet captures or source identities are published.
