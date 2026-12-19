# Final handoff and demo checklist

## Submission files

The [final Word report](GhostScan_Stage3_Final_Report.docx) is included alongside the public source code. The raw captures and derived packet tables are excluded; authorized experiment reproduction requires the separately retained private lab-data backup and pinned upstream training inputs.

## Launch from repository root

1. Use Python 3.13. Run `python gui/serve.py` and open http://127.0.0.1:8765 for archived viewing.
2. To demonstrate actual inference, install `gui/requirements.txt`, extract the pinned upstream ZIP privately and launch `python gui/serve.py --data-dir /path/to/rf-port-scans/data`. Use only the authorized labeled Round 3 archive.
3. Open Archive intake, choose the archive and click Run offline evaluation. Export a JSON report if needed. Keep raw captures and training files outside the release repository.
4. Stop the local server with Ctrl+C.

## Demo narrative

- Research goal: study speed-independent behavioral features for port-scan detection. This is an offline research prototype, not a production intrusion detection system.
- Explain source-grouped non-overlapping 20-packet blocks and four features. Show the selected capture's label and recorded model decision.
- Show the archived four-capture result (2/2 scan captures alerted, 0/2 benign capture alerts). Distinguish it from block-level results (2/15 scan-associated blocks flagged and 0/35 benign blocks).
- Open Model validation: pooled recall 13.61%, F1 22.54%, FPR 3.71%; mean outer ROC-AUC 90.70%. Explain that AUC is ranking, not accuracy.
- Discuss the matched cleaning-policy study and limitations documented in the paper. The revised evaluation does not support broad generalization. No claim of superiority over named IDS products is justified.
- Close with the proposed further independent validation and comparison to actual IDS implementations.

## Release gates

- [x] Archived Stage 3 report and reproducibility documentation exist.
- [x] Approved GUI identity implemented without external UI libraries.
- [x] Nine simulated-DOM checks on the standalone preview passed on 15 December; not a full browser test.
- [x] Four core bibliographic records verified; stable publication links added.
- [ ] Confirm full production UI browser interaction and visual rendering on an authorized local browser.
- [x] Final archive checks, ten result-consistency assertions and standalone preview syntax check recorded; changed-file list inspected.
- [ ] Fresh full Python regression run on the final revision.
- [x] Extended final paper and validation figure completed; formatted PDF delivered separately. Instructor-specific format not verified.
- [ ] Named IDS comparisons and additional independent traffic variants remain incomplete; disclose explicitly if not performed.
- [x] Final submission links and documented scope prepared. Do not publish raw datasets/captures.
