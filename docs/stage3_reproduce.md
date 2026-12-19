# Reproduce the Stage 3 evaluation

The upstream training repository is https://github.com/jasonmpittman/rf-port-scans, pinned at commit 1d88fa912bd6ed2e0421bd475853d387834dd101.

Required files in its data directory:
- bertoli_lan_attack_dataset.csv
- bertoli_lan_bonafide_dataset_20191121.csv.gz
- bertoli_lan_attack_labels.csv

The original evaluation used the pinned upstream ZIP. The [input inventory](stage3_input_restoration.md) lists the verified digests for all three files. Keep the inputs outside the working tree. Before training, obtain the exact revision and inspect its license and dataset provenance.

From the GhostScan repository root, with Python 3.13.5 and the previously tested NumPy 2.3.5, pandas 2.2.3, scikit-learn 1.8.0 environment:

```sh
python tools/run_stage3.py --data-dir /path/to/rf-port-scans/data --archive /path/to/ghostscan_round3.tar.gz --output stage3_results.json
```

The pipeline hashes its training inputs; builds the original and augmented development blocks; performs grouped nested evaluation and per-tool holdout calibration; selects a threshold using development data; then evaluates the archive without reusing its labels for training. It records capture-level metrics and latency, and counts incomplete/unscorable captures. The upstream reference is recorded, but the operator must independently ensure the inputs came from that exact revision; the program hashes supplied inputs rather than enforcing Git blob hashes.

This runner is a revised analysis, not an exact historical reproduction. It preserves all benign training sources by default, uses the updated group-aware calibration, and leaves the original experiments untouched. If the dataset includes conflicting source labels or insufficient groups for the requested folds, execution fails explicitly rather than silently weakening validation.

## Tests

Install the dependencies with `python -m pip install -r gui/requirements.txt`. Run `python -m unittest discover -s tools -v` for the public tests. Three integration tests require a private Round 3 archive. To run all tests on Linux or macOS, use the following command.
```sh
GS_TEST_ARCHIVE=/path/to/ghostscan_round3.tar.gz python -m unittest discover -s tools -p 'test_*.py' -v
```

On Windows PowerShell, set `$env:GS_TEST_ARCHIVE` to the full path of the authorized archive before running the same unittest discovery command.

The archive integration test uses a fixture classifier. Its predictions test the scoring interface. For measured model performance, see the [recorded evaluation](../results/stage3_verified_model.json). The original combined run exceeded its time limit, so nested validation, tool holdout and final scoring were completed separately with the same configuration.

See [GUI setup](../gui/README.md) for interactive use and [release verification](release_verification.md) for the scope of the checks.
