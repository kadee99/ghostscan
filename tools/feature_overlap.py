"""Aggregate feature-collision audit on verified development data only."""
import argparse
import hashlib
import io
import json
import math
import zipfile
from collections import Counter
from pathlib import Path

import pandas as pd

HASHES = {
    'bertoli_lan_attack_dataset.csv': '79b0ad8d23d49c875699dcfe0c0d6eb8f79fea6d8a57726bc49566144595b6a5',
    'bertoli_lan_bonafide_dataset_20191121.csv.gz': 'd165cfff10129bbaf33c2c427ba7c949b2186b6c443b98d468a7774b95d3367f',
    'bertoli_lan_attack_labels.csv': 'fcad2f3bcbca0aa1a22ffff12c1c346c10d026c2f4f32da7228389fd9ebc654c',
}
COLS = {'frame_info.time_epoch': 't', 'ip.src': 'src', 'tcp.dstport': 'port', 'tcp.len': 'length', 'tcp.flags': 'flags'}


def signature(rows):
    ports = Counter(r[1] for r in rows)
    entropy = -sum((n/20)*math.log2(n/20) for n in ports.values())/math.log2(20)
    return (len(ports), round(entropy, 12), sum(r[2] > 0 for r in rows),
            sum(bool((r[3]&2) and not(r[3]&16)) or r[3] in (0,1,41) for r in rows))


def load(raw, name):
    frame = pd.read_csv(io.BytesIO(raw), compression='gzip' if name.endswith('.gz') else None,
                        usecols=list(COLS), low_memory=False, dtype={'tcp.flags': str}).rename(columns=COLS)
    frame = frame.dropna(subset=['t','src','port','flags']).copy()
    frame['length'] = frame.length.fillna(0)
    frame['flags'] = frame['flags'].map(lambda value: int(value, 16))
    return frame.sort_values('t', kind='stable')


def audit(path):
    with zipfile.ZipFile(path) as z:
        raw = {}
        for name, digest in HASHES.items():
            members = [m for m in z.namelist() if m.endswith('/data/'+name)]
            if len(members) != 1:
                raise ValueError('missing or ambiguous input')
            raw[name] = z.read(members[0])
            if hashlib.sha256(raw[name]).hexdigest() != digest:
                raise ValueError('input hash mismatch')
    names = list(HASHES)
    labels = pd.read_csv(io.BytesIO(raw[names[2]]))
    if labels.ip.duplicated().any():
        raise ValueError('duplicate source labels')
    known = set(labels.ip)
    tally = [Counter(), Counter()]
    for y, name in ((1,names[0]),(0,names[1])):
        for source, group in load(raw[name], name).groupby('src', sort=True):
            if y and source not in known:
                continue
            rows = list(group[['t','port','length','flags']].itertuples(index=False, name=None))
            tally[y].update(signature(rows[i:i+20]) for i in range(0,len(rows)-19,20))
    benign, scan = tally
    common = benign.keys() & scan.keys()
    total = sum(benign.values())+sum(scan.values())
    if total != 5404:
        raise ValueError('unexpected original block count')
    unavoidable = sum(min(benign[s],scan[s]) for s in common)
    return dict(input_sha256=HASHES, original_blocks=total, benign_blocks=sum(benign.values()),
                scan_blocks=sum(scan.values()), distinct_signatures=len(benign.keys()|scan.keys()),
                shared_signatures=len(common), benign_blocks_in_shared_signatures=sum(benign[s] for s in common),
                scan_blocks_in_shared_signatures=sum(scan[s] for s in common),
                minimum_in_sample_errors_on_rounded_representation=unavoidable,
                maximum_in_sample_accuracy_on_rounded_representation=1-unavoidable/total,
                scope='Original development blocks only; no augmentation, no Round 3, no model fitting. Entropy rounded to 12 decimals. Count features are exact equivalents of the normalized fractions. In-sample bound for deterministic classifiers using this rounded representation only, not an estimate of held-out performance. No individual signatures or source identifiers exported.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zip', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = audit(args.zip)
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False)+'\n', encoding='utf-8')
    print(json.dumps(result, indent=2))
