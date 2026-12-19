# Capture Examiner

## Archived viewer

From the repository root, run `python gui/serve.py` and open [http://127.0.0.1:8765](http://127.0.0.1:8765). On Windows, `py gui/serve.py` also works with the Python launcher. The archived viewer uses the standard library. See the [demo guide](../docs/final_handoff.md).

## Optional offline scoring

Use Python 3.13 and the [pinned training inputs](../docs/stage3_reproduce.md). Replace the example directory with the path to the extracted data.

```sh
python -m pip install -r gui/requirements.txt
python gui/serve.py --data-dir /path/to/rf-port-scans/data
```

The server checks all three training-file digests, fits the 300-tree Random Forest and uses the archived threshold of 0.80. Under **Archive intake**, choose an authorized Round 3 tar.gz file and select **Run offline evaluation**. Save the resulting JSON with **Save report**.

The archive must contain classic Ethernet IPv4 TCP PCAP files, `labels.csv` and `checksums.txt` under `ghostscan_round3/`. The limits are 8 MiB compressed and 64 MiB expanded. The server binds to the loopback address and processes uploads in a temporary directory. New evaluations leave the stored results unchanged.
