# GhostScan — The Dead File

Browser-based interface for archived Stage 3 results and optional offline scoring of labeled capture archives. It never performs live scans. Capture-level and block-level measurements are kept separate.

## Archived-results viewer
From the repository root, run:
```sh
python gui/serve.py
```
Open http://127.0.0.1:8765 in your browser. Windows users can replace python with py. No additional Python packages are needed for archived viewing. Ctrl+C stops the server.

## Actual model scoring
Extract the supplied upstream research ZIP. Use Python 3.13 and the tested dependency versions:
```sh
python -m pip install -r gui/requirements.txt
python gui/serve.py --data-dir /path/to/rf-port-scans/data
```
On Windows quote the actual extracted data directory. The three training files must match the archived SHA-256 values. Startup retrains the archived 300-tree RF and uses the previously selected threshold of 0.80 without using the uploaded archive for tuning. Select a labeled tar.gz archive in the existing Round 3 format; the archive must contain PCAPs, labels.csv and checksums.txt under ghostscan_round3/. Open Archive intake and click Run offline evaluation. Filter results and export JSON. New evaluations do not overwrite the archived research measurements.

## Scope and test status
Localhost only. Classic Ethernet IPv4 TCP PCAP archives, maximum 8 MiB compressed and 64 MiB expanded. The server validates the session, checks archive integrity, and does not permanently store raw captures. Research prototype, not a production IDS. All 15 existing tests passed. Local HTTP integration checks passed for archived-viewer startup, actual retraining and exact reproduction of Round 3 predictions, invalid archive rejection and invalid session rejection. JavaScript syntax passed. Full interactive browser testing was blocked by the execution environment's browser policy. The remaining proposed independent traffic variants and actual named IDS benchmarks remain incomplete.

## Approved interface and release checks
The Dead File is the approved monochrome desktop-style capture examiner. It uses original inline vector branding and plain HTML, CSS and JavaScript. The capture list, model validation, archive intake and About panels are distinct views. Selecting a capture exposes its recorded properties and aggregate block counts, not invented chronological packet sequences.

On 15 December 2026, nine simulated-DOM JavaScript regression checks passed on the standalone archived-data preview: four capture rows, footer counts, alert filter, selected capture details, validation tab, restore, disabled scoring in archive-only mode, clear log and JSON export. This is not a browser rendering or live scoring test of the production page. Chromium blocked local-file navigation with ERR_BLOCKED_BY_ADMINISTRATOR; full visual verification remains pending. The production HTML continues to use the local HTTP API; the standalone preview has embedded archived data and no live scoring capability.
