# Reproduce the Stage 3 evaluation

The upstream training repository is https://github.com/jasonmpittman/rf-port-scans, pinned at commit 1d88fa912bd6ed2e0421bd475853d387834dd101.

Required files in its data directory:
- bertoli_lan_attack_dataset.csv
- bertoli_lan_bonafide_dataset_20191121.csv.gz
- bertoli_lan_attack_labels.csv

The author subsequently supplied the pinned upstream ZIP, and all three required files were verified against their upstream Git blob hashes. They are not included in this repository. Before training, obtain the exact revision and inspect its license and dataset provenance.

From the GhostScan repository root, with Python 3.13.5 and the previously tested NumPy 2.3.5, pandas 2.2.3, scikit-learn 1.8.0 environment:

```sh
python tools/run_stage3.py --data-dir /path/to/rf-port-scans/data --archive /path/to/ghostscan_round3.tar.gz --output stage3_results.json
```

The pipeline hashes its training inputs; builds the original and augmented development blocks; performs grouped nested evaluation and per-tool holdout calibration; selects a threshold using development data; then evaluates the archive without reusing its labels for training. It records capture-level metrics and latency, and counts incomplete/unscorable captures. The upstream reference is recorded, but the operator must independently ensure the inputs came from that exact revision; the program hashes supplied inputs rather than enforcing Git blob hashes.

This runner is a revised analysis, not an exact historical reproduction. It preserves all benign training sources by default, uses the updated group-aware calibration, and leaves the original experiments untouched. If the dataset includes conflicting source labels or insufficient groups for the requested folds, execution fails explicitly rather than silently weakening validation.

Test command:
```sh
GS_TEST_ARCHIVE=/path/to/ghostscan_round3.tar.gz python -m unittest discover -s tools -p 'test_*.py' -v
```

Local result on 14 December 2026: 15 tests passed, including the uploaded archive, integrity checks, group isolation tests and the archive scoring interface using a fixture classifier. The actual upstream training, nested validation, held-out tool evaluation and independent capture scoring were subsequently completed in separate runs; see results/stage3_verified_model.json. The combined run exceeded the execution time limit. The fixture classifier's scores are not empirical model performance. The paper draft is at docs/paper_draft.md. The final report must retain the pending results and limitations until measurements are available.

## GUI

See [GUI setup](../gui/README.md). Both the archived viewer and verified-input retraining/scoring modes were exercised through the local HTTP API. Full browser interaction testing remains pending.
