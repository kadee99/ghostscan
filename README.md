# GhostScan — The Dead File

EE-353 Computer Networks · NUST SEECS · Kareem Azzam

GhostScan examines recorded TCP traffic for signs of port scanning. A Random Forest classifies groups of 20 packets from the same source. The viewer displays the recorded decisions, first-alert times and validation metrics offline.

## Open the demo

Extract the source ZIP or clone the repository. From the directory containing this README, run the following command with Python 3.12 or 3.13.

```sh
python gui/serve.py
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). On Windows, use `py gui/serve.py` if Python is installed through the Python launcher. Press Ctrl+C in the terminal to stop the server.

The archived demo uses only the Python standard library. It opens four recorded results without any private data files. For a walkthrough, see the [demo guide](docs/final_handoff.md).

## Reports and evidence

- [Final course report (Word)](docs/GhostScan_Stage3_Final_Report.docx) and [extended report](docs/GhostScan_Final_Report.md)
- [Stage 3 results](results/stage3_verified_model.json) and [validation figure](docs/figures/stage3_validation.svg)
- [Reproduction instructions](docs/stage3_reproduce.md), [evaluation methods](docs/stage3_research_audit.md) and [verification checks](docs/release_verification.md)
- [Stage 2 experiments, figures and results](ghostscan_stage2/README.md)

## Findings

The detector flagged both scan recordings and neither benign recording in the four-capture lab evaluation. Two simple rate rules matched that result. Across the scan recordings, GhostScan flagged 2 of 15 complete blocks.

In the larger source-disjoint evaluation, block recall was 13.61%, F1 was 22.54% and the false-positive rate was 3.71%. Mean ROC-AUC was 0.9070. Mean recall for held-out tools was 20%. These results limit what can be concluded about unfamiliar traffic. Broader independent traffic tests and comparisons with named intrusion detection systems remain future work.

## Source and data

The [viewer](gui/README.md) reads stored results by default. The [evaluation scripts](tools/) support separate offline training and scoring with authorized inputs. The source package excludes raw captures, packet tables and training datasets.
