# Stage 3 offline validation: execution record

Date: 2026-12-14. No live network activity is required.

## Completed and tested

- `tools/round3_audit.py`: read-only verification of PCAP archive, label manifest, hashes, IPv4/TCP streams, feature bounds and the two historical simplified threshold baselines. It supports classic Ethernet PCAP, not pcapng, IPv6 or VLAN-tagged traffic. It deliberately emits aggregate counts rather than packet payloads.
- `results/round3_audit.json`: output of the actual uploaded archive audit (1,976 total packets; 1,031 eligible TCP packets; 50 full blocks; 31 tail packets). The raw archive remains private and separate.
- `tools/grouped_validation.py`: independently calibrates the threshold inside the outer training partition, keeps augmentation restricted to training source/tool pairs, and checks source group separation. Supports nested grouped evaluation and held-out tool evaluation. These are new evaluation utilities, not replacement archived scores.
- Thirteen local tests passed: eight capture-audit tests (including real archive and tampered copy) and five grouped-validation tests on synthetic fixtures. Synthetic fixtures establish code behavior, not detection performance.

## Reproduce the tested work

From the repository root (Python 3.13.5, NumPy 2.3.5, pandas 2.2.3, scikit-learn 1.8.0 were used for this test run):

```sh
python tools/round3_audit.py /path/to/ghostscan_round3.tar.gz
GS_TEST_ARCHIVE=/path/to/ghostscan_round3.tar.gz python -m unittest discover -s tools -p 'test_*.py' -v
```

The archive-dependent tests are skipped if GS_TEST_ARCHIVE is not supplied.

## Remaining model gate

The original training inputs are in the upstream Pittman repository, not in the GhostScan repository or uploaded lab archive. The execution environment could not download them. To run the new grouped evaluator on real data, first obtain and hash the original Bertoli attack CSV, benign CSV.gz and attack labels; produce original and augmented development blocks with the existing feature definitions. Then call grouped_outer and leave_tool_out with those blocks and a fixed benign group holdout. Keep Round 3 entirely out of model selection and threshold calibration. Record the exact data revision, cleaning policy and dependency versions. Do not replace Stage 2 metrics until the new run succeeds. Actual IDS tool comparisons and the outstanding proposed Round 3 conditions remain pending.
