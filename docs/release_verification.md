# Release verification — 15 December 2026

## Checks performed in the finalization session

- The supplied upstream ZIP's three data-file SHA-256 values and supplied Round 3 archive digest match the recorded values.
- All four PCAP SHA-256 digests match the archive manifest.
- Ten cross-file consistency assertions passed: outer fold totals, capture block totals, tail accounting, capture decisions, matched unfiltered folds, matched class populations, filtered totals, feature-overlap totals and bound, independent-report decision/latency match, and common input hashes. These validate stored results, not newly fitted models.
- Node syntax check passed for the standalone approved Dead File preview.
- The attempted real Chromium preview via localhost was blocked by administrator policy (ERR_BLOCKED_BY_ADMINISTRATOR).
- The PR file list was inspected before finalization: Stage 3 additions consisted of documentation, source, result JSON and tests, not raw capture files.
- A formatted five-page PDF was generated separately for the author; the extended report source and validation figure are retained in this repository.

## Previously recorded checks (not freshly rerun)

15 Python tests, localhost API integration including frozen-model reproduction and rejection checks, and nine simulated-DOM preview checks passed in earlier sessions as documented in the GUI and reproduction instructions. Full final-revision Python test execution and visual production-browser verification were not completed in this session.

## Scope

The course deliverable preserves the negative results and unperformed comparisons explicitly. Actual named IDS implementations and broader independent traffic variants remain future work; no claim of operational robustness or successful full benchmark completion is made. Confirm instructor submission-format requirements. No raw data are included in this release's new files.
