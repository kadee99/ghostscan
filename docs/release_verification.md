# Release checks

The archived viewer and the optional model evaluation have different input requirements.

| Check | Result |
|---|---|
| Archived viewer | The local server returned the packaged HTML and the saved Stage 3 results through its HTTP API. Scoring was disabled without training inputs. |
| Public test suite | 12 tests passed. Three archive-dependent tests were skipped without the Round 3 archive. |
| Test suite with authorized archive | All 15 tests passed, including archive integrity, group separation and fixture-based scoring. |
| Saved measurements | The [Stage 2 audit](../tools/audit_archived_results.py) and [Stage 3 summary](../tools/summarize_stage3.py) checked the stored results. |

See the [reproduction guide](stage3_reproduce.md) for commands and dependency versions. The [independent model recheck](../results/stage3_independent_recheck.json) records a separate retraining run. The release checks did not repeat training or verify every interaction in a browser.

The detector was evaluated on a limited set of lab recordings. Additional independent traffic conditions and named IDS comparisons remain open research questions.
