# GhostScan: Machine Learning-Based Detection of Slow and Stealthy Port Scans

**Kareem Azzam — NUST SEECS, EE-353 Computer Networks, BESE-16B, CMS 534345**

Working conference-paper draft, 14 December 2026. Not submission-ready. Existing Stage 2 measurements and new offline audit results are distinguished throughout; no pending result is imputed.

## Abstract

Packet-header classifiers can report high random-split accuracy without generalizing to unfamiliar scanning tools. Rate-based detection also depends on how quickly observations accumulate. GhostScan investigates a behavior-based alternative that aggregates consecutive TCP packets by source and classifies blocks using destination-port diversity, normalized port entropy, payload fraction and a strict probe-like flag fraction. The Stage 2 study compared four per-packet classifiers, two simplified threshold rules and five block classifiers. Archived development results show that block Random Forest achieved grouped calibration F1 of 0.943 and mean held-out-tool block recall of 0.798, versus 0.080 for the per-packet Random Forest; those estimates remain preliminary because the held-out evaluation reused a globally selected threshold. The archived v2 detector identified 17/17 first-round scan captures and 4/4 slow-scan captures without flagging any of 119 benign blocks. These captures informed the method's development and are not independent validation. A new four-capture laboratory subset has been integrity-verified and contains 50 complete labeled feature blocks. Both historical simplified threshold baselines identified both ordinary scan captures without flagging either benign capture. A newly trained 300-tree RF, calibrated on development data at threshold 0.80, detected both scan captures and raised no benign alerts. However, the stricter nested evaluation on unfiltered development data yielded pooled block recall of 0.136 and F1 of 0.225, with mean held-out-tool recall of 0.20. The results therefore demonstrate limited capture-level success, not robust generalization.

## I. Introduction

Network intrusion detection systems must distinguish suspicious reconnaissance from legitimate traffic. The revised proposal identifies two limitations of existing approaches: fixed rate rules can miss activity spread across longer time intervals, and packet-level supervised classifiers may depend on tool-specific header characteristics. The research question is whether a classifier using aggregate source behavior offers improved generalization over these alternatives.

The project contributions are a source-block feature representation, a controlled comparison with existing packet-level and simplified rate-based baselines, a small labeled laboratory dataset, and a more rigorous source-disjoint evaluation workflow. The emphasis is measurement and reproducibility rather than claims of operational readiness.

## II. Related work

Pittman's reproduction of Random Forest port-scan studies [1] provides the primary ML reference and uses the Bertoli et al. dataset [2]. The revised proposal also discusses Belalis et al. [3] on dependence on packet-header characteristics, and Wu et al. [4] on covert scan detection. The project builds on these studies through comparative evaluation on a small controlled laboratory dataset. Snort, Suricata, Zeek, PSAD and TRW were named in the original proposal; actual tool-specific benchmark runs are not yet evidenced. The two implemented threshold rules must not be described as executions of those tools.

## III. Method

### A. Representation

GhostScan partitions ordered TCP observations associated with a source into non-overlapping blocks of 20 packets. Its v2 feature vector contains the fraction of distinct destination ports, entropy of the destination-port distribution normalized by log2(20), fraction of packets with payload, and fraction matching the historical strict probe flag definition. The features do not directly incorporate timestamps. This does not establish invariance to every change in network conditions, and a block must accumulate before the detector can issue an alert.

### B. Model and evaluation

The development implementation evaluates Random Forest, Decision Tree, gradient boosting, SVM and stacking on the four features. Its archived Random Forest configurations use 300 trees, maximum depth eight, balanced class weights and seed 42. The Stage 2 threshold criterion seeks at most 5% benign block false positives on grouped out-of-fold predictions. A training-only retransmission augmentation is included in v2.

The revised evaluation uses outer source-disjoint partitions and inner grouped threshold selection. Augmented examples must originate from the training partition. The leave-one-tool-out test calibrates the threshold without the excluded tool. A fixed final model is trained and calibrated using development data only, before opening the independent capture archive. The new workflow retains all labeled benign development sources by default rather than removing sources according to behavioral characteristics; this is a deliberate methodological change, not an exact reproduction of the filtered Stage 2 data. A matched-fold sensitivity comparison with historical exclusions applied only to training fits is reported in Section V-D.

## IV. Experimental setup

The Stage 2 environment comprised Kali and Ubuntu Server on an isolated VirtualBox host-only network. Ubuntu provided Apache, SSH and FTP. The first two rounds contained 21 positive scan captures and two benign captures. The milestone report describes the upstream development dataset and its five tool families.

The new December 14 laboratory subset used Kali 192.168.56.102 and Ubuntu 192.168.56.104. The capture inventory and checksum manifest were verified offline. All four recordings reported zero kernel packet drops. The two benign recordings cover web requests, ICMP, SSH, SCP, a failed anonymous FTP login and successful SFTP transfers. The two positive recordings contain ordinary TCP connect scans. The dataset is small and uses one source and one target; it does not establish coverage of the other proposed scan variations.

| Capture | Label | Total packets | Eligible TCP packets | Complete blocks |
|---|---|---:|---:|---:|
| Mixed traffic | Benign | 1233 | 661 | 33 |
| File transfer | Benign | 122 | 58 | 2 |
| Standard scan | Scan | 211 | 106 | 5 |
| Second standard scan | Scan | 410 | 206 | 10 |
| Total | | 1976 | 1031 | 50 |

Eligible TCP refers to packets matching the labeled source-to-target IPv4/TCP stream. There are 31 unused incomplete tail packets. Capture-level and block-level metrics have different denominators.

## V. Results

### A. Archived development results (preliminary)

| Method | Validation statistic | Mean held-out-tool recall | Round 1 detected | Round 2 detected |
|---|---|---:|---:|---:|
| Per-packet RF | Random-split accuracy 99.99% | .080 | 1–5/17 | 0–1/4 |
| Per-packet DT | Random-split accuracy 99.92% | .401 | 0–15/17 | 0–3/4 |
| Per-packet GB | Random-split accuracy 99.98% | .207 | 7–14/17 | 0–3/4 |
| Per-packet SVM | Random-split accuracy 98.46% | .188 | 4–5/17 | 0/4 |
| Block RF | Grouped calibration F1 .943 | .798 | 17/17 | 4/4 |
| Block DT | Grouped calibration F1 .830 | .660 | 17/17 | 4/4 |
| Block GB | Grouped calibration F1 .941 | .604 | 17/17 | 4/4 |
| Block SVM | Grouped calibration F1 .912 | .524 | 17/17 | 4/4 |
| Block stacking | Grouped calibration F1 .929 | .602 | 17/17 | 4/4 |

Sources: Stage 2 milestone report, exp07a_perpacket_ml.json, exp07a2_perpacket_seeds.json and exp07b_block_ml_merged.json. The per-packet lab ranges are from five training samples; the block-level held-out recall and per-packet held-out recall measure different classification units. Random-split accuracy is not comparable directly to grouped calibration F1. The block SVM exceeded the intended 5% calibration FPR cap.

The archived exp05/exp06 v2 Random Forest at threshold .64 reports 17/17 and 4/4 detection, zero false alerts on 119 benign blocks and slow-capture first-alert delays of 340–381 seconds. The separate exp07b Random Forest used threshold .73; the latency results must not be attributed to that configuration. The historical models missed held-out zmap single-port traffic.

### B. Newly verified subset

| Method | Positive captures detected | Benign captures flagged |
|---|---:|---:|
| Simplified threshold-fast | 2/2 | 0/2 |
| Simplified threshold-slow | 2/2 | 0/2 |
| Frozen Stage 3 Random Forest | 2/2 | 0/2 |

The baseline measurements are reproduced by tools/round3_audit.py. The new subset does not discriminate between the two rate rules and does not establish GhostScan's superiority. A four-capture sample is insufficient to support broad performance estimates.

### C. Revised model results (measured)

All three training inputs match the Git blob hashes of upstream revision 1d88fa912bd6ed2e0421bd475853d387834dd101. The revised analysis used 5,404 original blocks from 383 distinct source groups and 6,633 augmented blocks. No source had conflicting labels. No behavioral benign exclusions were applied. The complete combined run exceeded the execution time limit; nested CV, leave-one-tool-out, and final-model scoring were then completed separately with the same model configuration and inputs.

Five-fold outer / four-fold inner grouped evaluation produced pooled TP=251, TN=3428, FP=132, FN=1593; precision 0.6554, recall 0.1361, F1 0.2254, FPR 0.0371. Mean outer-fold ROC-AUC was 0.9070 (unweighted mean). These numbers differ materially from the earlier filtered and differently calibrated development results; this comparison cannot isolate the cause of the difference.

| Held-out tool | Recall | FPR |
|---|---:|---:|
| hping | 0.000 | 0.000 |
| masscan | 1.000 | 0.036 |
| nmap | 0.000 | 0.000 |
| unicornscan | 0.000 | 0.015 |
| zmap | 0.000 | 0.037 |

Mean held-out-tool recall is 0.20. The revised detector does not establish reliable generalization across tools. The final 300-tree model, using threshold 0.80 selected only on development data, classified all four independent captures correctly (TP=2, TN=2, FP=0, FN=0). At block level, it flagged 2 of 15 scan-associated blocks and 0 of 35 benign blocks; scan-associated blocks may also contain ordinary packets, so block labels are capture-derived rather than independently annotated. The four-capture result is not evidence of superiority to either threshold baseline. No model or threshold changes were made based on the Round 3 outcomes. Exact fold results and dataset hashes are stored in results/stage3_verified_model.json.

### D. Cleaning-policy sensitivity and uncertainty

A matched five-outer/four-inner-fold study kept the unfiltered calibration and test populations fixed and varied only whether the 16 historically excluded benign sources (450 of 3560 benign blocks) were included in training fits. All five unfiltered folds reproduced the revised results. In all five filtered-training folds no threshold on the fixed 0.05–0.95 grid satisfied the inner 5% FPR cap, triggering the explicit above-one no-alert fallback. The pooled filtered confusion counts were TP=0, TN=3560, FP=0, FN=1844 (F1 and recall zero). Mean outer ROC-AUC was 0.9142 versus 0.9070 unfiltered, indicating that the failure concerns the selected operating point, not necessarily ranking. This controlled comparison does not reproduce the historical filtered evaluation population or isolate every difference between Stage 2 and Stage 3. Two of five unfiltered outer folds exceeded the 5% FPR target despite feasible inner calibration.

For the independent four-capture subset, two-sided 95% Wilson intervals are 0.342–1.000 for recall (2/2) and 0–0.658 for false-positive rate (0/2). For benign blocks (0/35), the corresponding interval is 0–0.099. These intervals assume independent observations; the shared lab and within-stream dependence make them illustrative rather than operational guarantees. Full sensitivity results are recorded in results/stage3_cleaning_sensitivity.json.

### E. Reproducibility and processing cost

A separate local rerun used the resupplied training ZIP, verified all three data-file digests, reconstructed 5,404 original and 6,633 augmented blocks from 383 source groups, and retrained the frozen 300-tree RF with the archived threshold of 0.80. The new run exactly reproduced the flagged-block counts and first-alert timestamps for all four Round 3 captures. No new capture was generated and no independent test data were used to select the threshold.

With Python 3.13.5, NumPy 2.3.5, pandas 2.2.3 and scikit-learn 1.8.0, using four RF worker threads in a CPU-limited local environment, ZIP verification, preparation and feature construction took 7.80 s; model fitting took 1.52 s. Per-capture digest verification, parsing and scoring took 0.64 s across the four recordings, excluding manifest/label reading. Twenty repeated probability predictions for the 50-block batch had median duration 0.188 s and empirical 95th percentile 0.301 s. These are illustrative processing measurements from one environment, not network alert delay, production throughput or deployment guarantees. See results/stage3_independent_recheck.json.

### F. Feature representation ambiguity

An additional development-only audit verified the original three data-file hashes and reconstructed the 5,404 original blocks (3,560 benign; 1,844 scan-labeled), without augmentation or independent lab data. Representing the three count-derived ratios as their equivalent integer counts and rounding normalized entropy to 12 decimal places produced 527 distinct feature signatures. Nine signatures occurred under both labels, involving 535 benign and 1,787 scan-labeled blocks. A deterministic classifier restricted to this rounded representation must assign a common label to identical signatures; summing minority-label counts within each signature gives a minimum of 357 in-sample errors and a maximum in-sample accuracy of 93.39% on these observations. This is a descriptive bound for the rounded representation, not a held-out estimate or a bound for a richer feature set. The shared signatures illustrate ambiguity in the existing representation, but do not by themselves establish the cause of every validation error or label correctness. Individual signatures and source identifiers are not exported. Reproduce with `python tools/feature_overlap.py /path/to/pinned-upstream.zip /path/to/new-overlap.json`; measured aggregate output is in results/stage3_feature_overlap.json.

## VI. Limitations

Rounds 1 and 2 influenced v2's design; the old threshold-selection and stacking procedures have methodological limitations. Historical benign-source filtering may change the evaluated population. A 20-packet block introduces observation delay and cannot characterize sources that never produce a complete block. The tested network has limited benign diversity, and the independent subset currently contains only standard scans. Results do not establish detection of distributed traffic or attribution of spoofed sources. Additional actual IDS comparisons, broader independent data and dependence-aware uncertainty estimates are required before generalizing to operational networks.

## VII. Conclusion

The preliminary experiments motivate investigation of source-block behavior as a complement to packet-level and rate-based detection. The work has produced a documented feature pipeline, archived comparative results, verified laboratory captures and an improved evaluation protocol. The independent trained-model run succeeds on the four ordinary laboratory captures, but stricter validation reveals weak block recall and poor generalization across most held-out tools. The hypothesis of superior generalization is not supported by the revised evaluation. Further independent experiments and real IDS comparisons are required.

## References

[1] J. M. Pittman, “Reproducing random forest efficacy in detecting port scanning,” arXiv:2302.09317, 2023. https://arxiv.org/abs/2302.09317

[2] G. D. C. Bertoli et al., “An end-to-end framework for machine learning-based network intrusion detection system,” IEEE Access, vol. 9, pp. 106790–106805, 2021. https://doi.org/10.1109/ACCESS.2021.3101188

[3] I. Belalis, G. Spathoulas and I. Anagnostopoulos, “Evading detection during network reconnaissance,” Proc. ICISSP, 2023, pp. 528–534. https://doi.org/10.5220/0011685900003405

[4] H. Wu et al., “PD-CPS: A practical scheme for detecting covert port scans in high-speed networks,” Computer Networks, vol. 231, art. 109825, 2023. https://www.sciencedirect.com/science/article/pii/S1389128623002700

## Submission checklist (remove from final paper)

- Pinned training-data evaluation completed in three separate runs; review measured results; matched cleaning-policy sensitivity completed.
- Historical operating points are distinguished; the matched training-only exclusion study is complete.
- Complete or explicitly disclose missing evaluation variants and named IDS comparisons.
- Bibliographic details verified against arXiv, publisher/index records; confirm instructor formatting requirements and generate final figures.
- Keep packet captures private until a release/privacy review is complete.
