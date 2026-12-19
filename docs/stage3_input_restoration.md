# Input restoration and cleaning-policy inventory

The upstream training files and Round 3 archive were verified offline on 14 December 2026. The release contains aggregate measurements and checksums.

## Verified inputs

All three training-file SHA-256 digests match results/stage3_verified_model.json:

| File | SHA-256 |
|---|---|
| bertoli_lan_attack_dataset.csv | 79b0ad8d23d49c875699dcfe0c0d6eb8f79fea6d8a57726bc49566144595b6a5 |
| bertoli_lan_bonafide_dataset_20191121.csv.gz | d165cfff10129bbaf33c2c427ba7c949b2186b6c443b98d468a7774b95d3367f |
| bertoli_lan_attack_labels.csv | fcad2f3bcbca0aa1a22ffff12c1c346c10d026c2f4f32da7228389fd9ebc654c |

All four labeled Round 3 PCAPs matched their supplied checksum manifest. This establishes integrity against the supplied manifest, not independent authenticity or new capture coverage.

## Measured historical cleaning inventory

Using the original Stage 2 benign-source exclusion rule from exp05_fixes.py on the supplied upstream benign CSV, grouping packets by source and counting complete 20-packet blocks:

| Quantity | Count |
|---|---:|
| Benign sources with complete blocks before exclusions | 351 |
| Benign blocks before exclusions | 3,560 |
| Sources matching historical exclusion rule | 16 |
| Complete benign blocks removed by historical rule | 450 |
| Benign blocks remaining | 3,110 |
| Fraction removed | 12.6404% |

The exclusion inventory reproduces the Stage 2 report's 16 sources and 450 blocks. These are source groups labeled benign by the upstream dataset; matching the rule does not independently prove malicious activity. No source identifiers or packet data are included in this report.

The [matched sensitivity study](stage3_cleaning_sensitivity.md) tests how these exclusions affect calibration and held-out results.
