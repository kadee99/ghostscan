# Stage 3 research audit and completion gates

Audit date: 2026-12-14. Source baseline: main at 8ed2813dab45bf6c1898abaf245d66d9ce05f788.
Basis: revised Stage 1 proposal, Stage 2 milestone report, checked-in scripts and result JSON. No experiments were rerun for this audit.

## Findings that affect the paper

1. **Development versus independent validation.** Rounds 1 and 2 informed the v2 design. Keep their 17/17 and 4/4 detections as development evidence, not a blind generalization claim. Round 3 must be independent, with preprocessing, classifier, threshold, and analysis plan frozen before the labels/results are inspected.
2. **Threshold leakage in leave-one-tool-out (LOTO).** In exp05_fixes.py and exp07b_block_ml.py, TH is selected using grouped out-of-fold predictions over all five tools, then reused for held-out-tool testing. Although the final classifier does not train on the held-out tool, threshold selection has seen that tool. Recalculate thresholds independently inside each outer training partition; report held-out recall and benign FPR per fold. Keep existing scores labeled preliminary.
3. **Calibration versus evaluation.** The reported grouped CV F1 and FPR use the same out-of-fold observations for threshold selection and performance reporting. These are calibration-set estimates. Use outer group-held-out folds with inner group-aware calibration for an independent estimate. Keep source groups disjoint, including augmentation.
4. **Stacking inner folds.** exp07b_block_ml.py uses StackingClassifier(cv=3), which is not group-aware internally. Outer grouped separation still holds, but inner meta-feature training can share related source blocks. Use explicit group-disjoint inner folds or label this comparison exploratory.
5. **Dataset cleaning sensitivity.** exp05_fixes.py removes benign sources using behavioral characteristics calculated over the benign dataset. This may remove legitimate difficult negatives and change the target population. Preserve a versioned exclusion ledger; compare original and filtered datasets; do not label removed traffic malicious without independent evidence.
6. **Two RF operating points.** exp05 A+B / final_v2.json records threshold 0.64, F1 0.938, FPR 0.049. exp07b merged RF records 0.73, F1 0.943, FPR 0.047. Establish why the same apparent RF configuration differs before attaching the 0.64 latency numbers to the 0.73 model. Freeze one explicitly identified artifact for final evaluation. Do not overwrite either result.
7. **False alarms and unit of analysis.** 0/53 and 0/66 are benign block counts, not proof of zero deployment FPR. Per-packet and block metrics have different denominators. exp07a_perpacket_ml.json reports nonzero SVM packet FPR; exp07a2 seed results report zero benign block alarms. Do not conflate these. For pooled 0/119, the exact one-sided 95% upper bound under independent Bernoulli blocks is about 2.49%; blocks from one host are correlated, so that bound is illustrative only.
8. **Known blind spots and latency.** The block model missed the single-port zmap traffic in LOTO. A full block is required before classification; slow-scan detection latency in the archived v2 run is 340–381 s. Short source streams and diverse benign traffic remain important limitations. Do not claim unconditional speed or tool independence.
9. **Reproducibility.** The root and ghostscan_stage2 directories duplicate most content, but the latter contains the latest ML comparison. Treat ghostscan_stage2 as canonical for the current audit. The parser scripts expect lab/ghostscan_data and lab2/ghostscan_data2, while captured files are checked in under lab_pcaps and lab_pcaps_round2. Repair the documented layout without deleting original artifacts. Dependencies are not pinned and the upstream dataset revision is not recorded in README. Record exact environment and upstream commit when rerunning.

## Proposal-to-evidence checklist

| Requirement | Current evidence | Gate |
|---|---|---|
| Base paper and four per-packet classifiers | exp01, exp07a, exp07a2 | reproduce from pinned inputs |
| Two threshold baselines | prior experiment JSON | keep separate from real IDS implementations |
| Four behavioral features and augmentation | exp05, exp06, exp07b | audit thresholds and freeze configuration |
| Five block classifiers | exp07b merged | independent evaluation |
| Round 1 and 2 captures | checked-in PCAPs, final_v2 | preserve provenance |
| Independent round 3 | not present in checked-in results | obtain independent authorized lab data, documented labels and capture conditions |
| Snort, Suricata, Zeek, PSAD, TRW | not evidenced as actual tool runs | distinguish real executions from simplified rule approximations |
| Decoy/distributed coverage, richer benign traffic, local masscan | proposed, not evidenced as completed | report missing until independently evaluated |
| ROC-AUC, timing, precision, recall, F1, FPR | partial | report per evaluation unit and split |
| Dataset release | captures in private repository | review consent, licensing, and identifiers before any publication |

## Final evaluation protocol

- Preserve Stage 2 files and results verbatim.
- Record source revision, dataset checksums, dependencies, model configuration, random seeds and threshold-selection procedure.
- Use source-disjoint outer folds; calibrate only within outer training data. Assert no group intersections and no held-out groups in augmentation.
- Select the final model using development data only. Freeze its version before independent capture evaluation.
- Report missed and unscorable runs, incomplete blocks, packet/block/source/run metrics separately, alert latency, uncertainty and limitations.
- For external IDS comparisons record exact version, configuration, input trace, alert mapping and whether the method was actually run or approximated.
- Never manufacture packet captures, IDS outputs or final scores. Restrict any live activity to explicitly authorized isolated lab equipment; offline analysis of existing captures can proceed independently.
