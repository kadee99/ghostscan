# Round 3 — initial capture validation (2026-12-14)

Actual PCAP archive received and inspected offline. All four SHA-256 digests in the supplied checksum manifest matched. All four label rows matched existing capture names. Captures were made in the isolated VirtualBox lab. The raw archive is retained separately, not committed here.

| Capture | Label | All packets | Labeled source-to-target TCP packets | Complete 20-packet blocks | Tail packets |
|---|---|---:|---:|---:|---:|
| benign_mixed.pcap | benign | 1233 | 661 | 33 | 1 |
| benign_filetransfer.pcap | benign | 122 | 58 | 2 | 18 |
| standard_scan.pcap | scan | 211 | 106 | 5 | 6 |
| scan_test2.pcap | scan | 410 | 206 | 10 | 6 |
| Total | | 1976 | 1031 | 50 | 31 |

Capture logs provided by the author reported zero kernel drops for each recording. Mixed benign includes HTTP successes and failures, ICMP, SSH and SCP. File-transfer capture includes one failed anonymous FTP login and successful SFTP transfers. Both scan captures are conventional TCP connect scans on the same authorized lab target. No actual user password was intentionally sent over FTP. Packet counts include traffic in both directions and some ARP; model input is labeled source-to-target TCP only.

Offline extraction of the four archived v2 behavioral features succeeded on all 50 complete blocks; all values were within their expected normalized ranges (floating-point tolerance). This is a feature extraction check, NOT a trained-model result. The remaining 31 eligible TCP packets are incomplete block tails.

## Existing simplified threshold baselines

Reimplemented the archived exp02_main.py sliding-window rule offline, unchanged window/count settings, using sorted labeled TCP streams and original timestamps. Both existing threshold rules flagged both standard scan captures and neither benign capture (run-level TP=2, TN=2, FP=0, FN=0 for each). This is not an execution of Snort, Suricata, Zeek, PSAD or TRW.

## Remaining gates

- Freeze the exact trained model, data revision, environment, and operating point before scoring these test captures; no trained-model predictions are claimed here.
- Treat these four files as a small new evaluation subset, not full completion of the proposed independent Round 3. Slow, decoy, distributed and other proposed variations have not been collected in this archive.
- Evaluate the remaining named IDS baselines, report limitations and uncertainty, and preserve raw evidence and checksums privately. Two positive and two negative captures from the same lab cannot establish broad generalization.

Independent rerun: `python tools/round3_audit.py /path/to/ghostscan_round3.tar.gz`. The total eligible TCP count has been corrected from 931 to 1031; the per-capture counts and 50 complete blocks are unchanged.
