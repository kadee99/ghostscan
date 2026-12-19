# Stage 2 experiments

This directory contains the historical experiment scripts, [aggregate results](results/) and [figures](figures/). The [Stage 3 analysis](../docs/GhostScan_Final_Report.md) explains how the evaluation changed. The main viewer uses the Stage 3 results and can run independently of this directory.

## Reproducing earlier experiments

Use a separate working copy of this directory. The historical scripts use relative paths and write into `results/` and `figures/`. They require Python, pandas, NumPy, scikit-learn, Scapy and Matplotlib.

- Place the [upstream dataset](../docs/stage3_reproduce.md) under `base/data/`.
- For authorized reproduction, place the Round 1 recordings under `lab/ghostscan_data/` and Round 2 recordings under `lab2/ghostscan_data2/`. These inputs are excluded from the source package.
- From this directory, run `python code/parse_lab.py` and `python code/parse_lab2.py` to build the local packet tables.

The numbered scripts in [code](code/) cover baseline reproduction, feature selection, slow-scan evaluation, retraining and classifier comparisons. The [negative result](results/negative_result_dedup.txt) documents the effect of retransmission deduplication. The [earlier figures](figures/earlier/) preserve two alternate versions of the original plots.
