"""Train and evaluate GhostScan offline using explicitly supplied development CSVs.

Round 3 is opened only after the model and threshold have been fixed.
No network traffic is generated, and raw packets are not exported.
"""
import argparse
import csv
import hashlib
import io
import json
import platform
import tarfile
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from grouped_validation import (FEATURES, calibrate, fit_training, grouped_outer,
                                leave_tool_out, metrics, rf_factory)
from round3_audit import audit, features, pcap_rows, read_member

UPSTREAM = '1d88fa912bd6ed2e0421bd475853d387834dd101'
FILES = ('bertoli_lan_attack_dataset.csv', 'bertoli_lan_bonafide_dataset_20191121.csv.gz',
         'bertoli_lan_attack_labels.csv')
COLS = {'frame_info.time_epoch': 't', 'ip.src': 'src', 'tcp.dstport': 'port',
        'tcp.len': 'length', 'tcp.flags': 'flags'}


def load_packets(path):
    frame = pd.read_csv(path, usecols=list(COLS), low_memory=False,
                        dtype={'tcp.flags': str}).rename(columns=COLS)
    frame = frame.dropna(subset=['t', 'src', 'port', 'flags']).copy()
    frame['length'] = frame.length.fillna(0)
    frame['flags'] = frame['flags'].map(lambda x: int(x, 16))
    return frame.sort_values('t', kind='stable')


def build_blocks(attack, benign, labels):
    original, augmented = [], []
    rng = np.random.RandomState(11)
    for data, y in ((attack, 1), (benign, 0)):
        for source, group in data.groupby('src', sort=True):
            if y and source not in labels:
                continue
            tool = labels[source] if y else 'benign'
            stream = list(group[['t', 'port', 'length', 'flags']].itertuples(index=False, name=None))
            def add(target, rows):
                for i in range(0, len(rows) - 19, 20):
                    target.append(dict(features(rows[i:i+20]), y=y, group=source, tool=tool))
            add(original, stream)
            if y:
                for rate in (.1, .2, .3):
                    add(augmented, [p for row, repeat in zip(stream, rng.rand(len(stream)) < rate)
                                    for p in ([row, row] if repeat else [row])])
    columns = FEATURES + ['y', 'group', 'tool']
    return pd.DataFrame(original, columns=columns), pd.DataFrame(augmented, columns=columns)


def score_archive(path, model, threshold):
    validated = audit(path)
    output = []
    with tarfile.open(path, 'r:gz') as archive:
        for row in csv.DictReader(io.StringIO(read_member(archive, 'labels.csv').decode())):
            _, packets = pcap_rows(read_member(archive, 'pcaps/' + row['file']), row['source_ip'], row['target_ip'])
            blocks = [features(packets[i:i+20]) for i in range(0, len(packets)-19, 20)]
            probs = model.predict_proba(pd.DataFrame(blocks, columns=FEATURES))[:,1] if blocks else np.array([])
            flagged = np.flatnonzero(probs >= threshold)
            output.append(dict(file=row['file'], label=row['label'], blocks=len(blocks),
                               flagged=int(len(flagged)), scorable=bool(blocks),
                               alert=bool(len(flagged)), first_alert_s=float(packets[20*(flagged[0]+1)-1][0]-packets[0][0]) if len(flagged) else None))
    scorable = [r for r in output if r['scorable']]
    y = [int(r['label']=='scan') for r in scorable]
    pred = [int(r['alert']) for r in scorable]
    return dict(captures=output, capture_metrics=metrics(y, pred) if set(y)=={0,1} else None,
                unscorable=sum(not r['scorable'] for r in output), inventory=validated['totals'])


def run(data_dir, archive, outer, inner):
    paths = [data_dir / f for f in FILES]
    digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    label_frame = pd.read_csv(paths[2])
    if label_frame.ip.duplicated().any():
        raise ValueError('duplicate attack label source')
    labels = dict(zip(label_frame.ip, label_frame.label.str.split('_').str[0]))
    original, aug = build_blocks(load_packets(paths[0]), load_packets(paths[1]), labels)
    if original.groupby('group').y.nunique().max() > 1:
        raise ValueError('a source has conflicting training labels; resolve provenance before training')
    nested = grouped_outer(original, aug, outer=outer, inner=inner)
    benign_groups = sorted(original[original.y == 0].group.unique())
    rng = np.random.RandomState(7)
    rng.shuffle(benign_groups)
    test_groups = set(benign_groups[:max(1, int(.3*len(benign_groups)))])
    loto = {tool: leave_tool_out(original, aug, tool, test_groups, inner=inner)
            for tool in sorted(original[original.y == 1].tool.unique())}
    threshold, feasible = calibrate(original, aug, folds=inner)
    model = fit_training(original, aug, rf_factory)
    result = dict(upstream_reference=UPSTREAM, input_sha256=digests,
                  versions=dict(python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__, sklearn=sklearn.__version__),
                  cleaning='no behavioral benign exclusions', original_blocks=len(original), augmented_blocks=len(aug),
                  nested_grouped_cv=nested, held_out_tool=loto, threshold=threshold,
                  calibration_grid_feasible=feasible, rf_parameters=model.get_params())
    # Do not use test results to choose the threshold or the model.
    if archive is not None:
        result['round3'] = score_archive(archive, model, threshold)
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir', type=Path, required=True)
    p.add_argument('--archive', type=Path)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--outer', type=int, default=5)
    p.add_argument('--inner', type=int, default=4)
    a = p.parse_args()
    result = run(a.data_dir, a.archive, a.outer, a.inner)
    a.output.write_text(json.dumps(result, indent=2, allow_nan=False)+'\n')
