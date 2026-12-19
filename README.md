# GhostScan — The Dead File

EE-353 Computer Networks · NUST SEECS · final course research prototype.

GhostScan is an offline behavioral port-scan detector and evidence examiner. It classifies complete 20-packet TCP blocks using a Random Forest, presents labeled archived evidence, and optionally scores authorized capture archives using verified training inputs. It does not generate live network traffic.

## Run the approved GUI

From the repository root, using Python 3.13:

```sh
python gui/serve.py
```

Open http://127.0.0.1:8765. The archived viewer requires no extra packages. For actual offline model scoring, install `gui/requirements.txt` and supply the exact pinned training-data directory as explained in [GUI setup](gui/README.md).

## Final deliverables

- [Final submission report (Word)](docs/GhostScan_Stage3_Final_Report.docx)
- [Extended research report](docs/GhostScan_Final_Report.md)
- [Validation figure](docs/figures/stage3_validation.svg)
- [Demo and handoff guide](docs/final_handoff.md)
- [Reproduction instructions](docs/stage3_reproduce.md)
- [Revised measured results](results/stage3_verified_model.json)
- [Release verification](docs/release_verification.md)

## Findings and scope

The frozen Stage 3 model alerted on both scan captures and neither benign capture in the four-capture Round 3 subset. Both simplified rate-rule baselines produced the same capture-level results. Nested grouped evaluation yielded 13.61% block recall, 22.54% F1, 3.71% FPR and mean ROC-AUC 0.9070. Mean held-out-tool recall was 20%. These results do not establish superiority or robust generalization. Historical Stage 2 measurements are retained separately.

Additional independent traffic variants and actual named IDS product comparisons were not completed. Full visual browser testing remains blocked in the assistant execution environment. This is not a production IDS. Raw packet captures, derived packet tables and upstream training data are not included in the public source-code release. The archived viewer, source code, aggregate results and figures remain available. The repository owner retains a separate private lab-data backup for authorized reproduction.

## Historical Stage 2 instructions (preserved)

Lab: Kali (attacker, 192.168.56.10/.11) -> Ubuntu victim (192.168.56.104, apache2 + vsftpd + ssh), host-only network.
Base paper: Pittman 2023, arXiv:2302.09317 (clone github.com/jasonmpittman/rf-port-scans into ./base).
Data (not publicly distributed): lab_pcaps/ (round 1: 17 scans + benign), lab_pcaps_round2/ (4 real slow scans, 20 s/probe, + mixed benign). Restore the original files from the private lab-data backup only if authorized before using the historical scripts.

Run order (project root; base/ cloned; pcaps unzipped to lab/ghostscan_data/ and lab2/ghostscan_data2/):
1. python3 code/parse_lab.py ; python3 code/parse_lab2.py   # pcaps -> packet tables
2. python3 code/exp01_reproduce_and_stress.py               # reproduce base RF + leave-one-tool-out
3. python3 code/exp02_main.py, exp03_feature_study.py       # first baselines / feature study (GhostScan v1)
4. python3 code/ghostscan_final.py                          # v1 pipeline + CV-chosen threshold
5. python3 code/exp04_real_slow.py                          # v1 and baselines on REAL slow scans
6. python3 code/exp05_fixes.py                              # fixes A (strict probes) and B (retransmission augmentation)
7. python3 code/exp06_final_v2.py                           # GhostScan v2 final results + figures
Needs: python3, pandas, numpy, scikit-learn, scapy, matplotlib.
Negative result: retransmission-dedup blocks collapsed the benign class (results/negative_result_dedup.txt).
