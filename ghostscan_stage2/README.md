# GhostScan - EE353 project work (Stage 2)
Lab: Kali (attacker, 192.168.56.10/.11) -> Ubuntu victim (192.168.56.104, apache2 + vsftpd + ssh), host-only network.
Base paper: Pittman 2023, arXiv:2302.09317 (clone github.com/jasonmpittman/rf-port-scans into ./base).
Data: lab_pcaps/ (round 1: 17 scans + benign), lab_pcaps_round2/ (4 REAL slow scans, 20 s/probe, + mixed benign).

Run order (project root; base/ cloned; pcaps unzipped to lab/ghostscan_data/ and lab2/ghostscan_data2/):
1. python3 code/parse_lab.py ; python3 code/parse_lab2.py   # pcaps -> packet tables
2. python3 code/exp01_reproduce_and_stress.py               # reproduce base RF + leave-one-tool-out
3. python3 code/exp02_main.py, exp03_feature_study.py       # first baselines / feature study (GhostScan v1)
4. python3 code/ghostscan_final.py                          # v1 pipeline + CV-chosen threshold
5. python3 code/exp04_real_slow.py                          # v1 and baselines on REAL slow scans
6. python3 code/exp05_fixes.py                              # fixes A (strict probes) and B (retransmission augmentation)
7. python3 code/exp06_final_v2.py                           # GhostScan v2 final results + figures
8. python3 code/exp07a_perpacket_ml.py ; exp07a2_perpacket_seeds.py     # existing per-packet ML (RF, DT, GB, SVM) + stability over 5 training samples
9. python3 code/exp07b_block_ml.py   (ONLY=SVM python3 ... for SVM alone)  # classifier comparison on GhostScan features incl. stacking
Needs: python3, pandas, numpy, scikit-learn, scapy, matplotlib.
Negative result: retransmission-dedup blocks collapsed the benign class (results/negative_result_dedup.txt).
