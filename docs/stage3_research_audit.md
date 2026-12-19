# Interpreting the evaluation

The [Stage 2 experiments](../ghostscan_stage2/README.md) informed the design of the detector. The [Stage 3 study](GhostScan_Final_Report.md) evaluates it under stricter conditions.

| Question | Evidence and limitations |
|---|---|
| Were the earlier estimates independent? | Rounds 1 and 2 influenced development. Stage 2 reused a globally calibrated threshold in tool holdouts. The stacking model also used ordinary internal folds. These results are exploratory. |
| What changed in Stage 3? | The classifier uses source-disjoint outer folds and calibrates its threshold within training data. Augmentation stays within the training partition. A separate evaluation holds out each tool during calibration and fitting. |
| Which threshold produced the results? | The historical latency tests used 0.64. The Stage 2 classifier comparison used 0.73 for Random Forest. The final Stage 3 model used 0.80. |
| Did cleaning affect the result? | In the [matched study](stage3_cleaning_sensitivity.md), excluding 16 benign sources during training made the false-positive target infeasible in every calibration fold. The fallback issued no alerts. |
| What does the lab test establish? | Four recordings in one lab yielded two correct scan alerts and zero false alarms. The two simplified rate rules achieved the same capture-level decisions. The sample cannot establish superiority over other systems. |

A source must produce a complete 20-packet block before the model can classify it. The [feature analysis](../results/stage3_feature_overlap.json) also records how often different labels share a feature signature. These limitations matter when interpreting the low recall on unfamiliar tools.
