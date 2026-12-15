"""Read-only offline evaluation of the labeled Round 3 PCAP archive.

Python standard library only. Never extracts archive members or emits payloads.
Reports existing simplified threshold baselines, not trained-model predictions.
"""
import argparse
import csv
import hashlib
import io
import ipaddress
import json
import math
import struct
import tarfile
from collections import Counter
from pathlib import PurePosixPath

BLOCK = 20
LIMIT = 32 * 1024 * 1024
ROOT = 'ghostscan_round3/'


def read_member(archive, name):
    members = [m for m in archive.getmembers() if m.name == ROOT + name]
    if len(members) != 1 or not members[0].isfile() or members[0].size > LIMIT:
        raise ValueError(f'invalid or missing archive member: {name}')
    return archive.extractfile(members[0]).read()


def pcap_rows(data, source, target):
    """Return count and (time, destination port, payload bytes, TCP flags) rows."""
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
               b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    if len(data) < 24 or data[:4] not in formats:
        raise ValueError('unsupported PCAP header')
    endian, scale = formats[data[:4]]
    major, minor, _, _, snap, link = struct.unpack_from(endian + 'HHIIII', data, 4)
    if (major, minor) != (2, 4) or link != 1:
        raise ValueError('only classic Ethernet PCAP 2.4 is supported')
    src, dst = ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(target).packed
    offset, count, rows = 24, 0, []
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError('truncated packet header')
        sec, frac, size, wire = struct.unpack_from(endian + 'IIII', data, offset)
        offset += 16
        if frac >= scale or size > min(snap, wire) or offset + size > len(data):
            raise ValueError('invalid packet record')
        p = data[offset:offset + size]
        offset += size
        count += 1
        if len(p) < 14 or p[12:14] != b'\x08\x00':
            continue
        ip = p[14:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6 or ip[12:16] != src or ip[16:20] != dst:
            continue
        ihl = (ip[0] & 15) * 4
        total = int.from_bytes(ip[2:4], 'big')
        if int.from_bytes(ip[6:8], 'big') & 0x3fff:
            raise ValueError('fragmented labeled TCP packet is unsupported')
        if ihl < 20 or total > len(ip) or total < ihl + 20:
            raise ValueError('truncated or malformed labeled TCP packet')
        tcp = ip[ihl:total]
        thl = (tcp[12] >> 4) * 4
        if not 20 <= thl <= len(tcp):
            raise ValueError('invalid TCP header length')
        rows.append((sec + frac / scale, int.from_bytes(tcp[2:4], 'big'), len(tcp) - thl, tcp[13]))
    return count, sorted(rows, key=lambda row: row[0])


def features(rows):
    if len(rows) != BLOCK:
        raise ValueError('requires one complete block')
    counts = Counter(row[1] for row in rows)
    return {'uniq_dport': len(counts) / BLOCK,
            'ent_dport': -sum((n / BLOCK) * math.log2(n / BLOCK) for n in counts.values()) / math.log2(BLOCK),
            'payload': sum(row[2] > 0 for row in rows) / BLOCK,
            'probe_strict': sum(bool((row[3] & 2) and not (row[3] & 16)) or row[3] in (0, 1, 41) for row in rows) / BLOCK}


def threshold_alert(rows, window):
    counts, left = Counter(), 0
    for right, row in enumerate(rows):
        counts[row[1]] += 1
        while row[0] - rows[left][0] > window:
            port = rows[left][1]
            counts[port] -= 1
            if counts[port] == 0:
                del counts[port]
            left += 1
        if len(counts) >= 15:
            return True
    return False


def audit(path):
    with tarfile.open(path, 'r:gz') as archive:
        manifest = {}
        for line in read_member(archive, 'checksums.txt').decode().splitlines():
            digest, name = line.split()
            if name in manifest or len(digest) != 64 or PurePosixPath(name).name != name:
                raise ValueError('invalid checksum manifest')
            manifest[name] = digest
        labels = list(csv.DictReader(io.StringIO(read_member(archive, 'labels.csv').decode())))
        names = [row['file'] for row in labels]
        if not labels or len(set(names)) != len(names) or set(names) != set(manifest):
            raise ValueError('label/checksum mismatch')
        actual = {m.name.removeprefix(ROOT + 'pcaps/') for m in archive.getmembers()
                  if m.isfile() and m.name.startswith(ROOT + 'pcaps/')}
        if actual != set(names):
            raise ValueError('unlabeled or missing PCAP')
        result = []
        for label in labels:
            name = label['file']
            if not name.endswith('.pcap') or label['label'] not in ('benign', 'scan'):
                raise ValueError('invalid label')
            data = read_member(archive, 'pcaps/' + name)
            if hashlib.sha256(data).hexdigest() != manifest[name]:
                raise ValueError(f'checksum mismatch: {name}')
            count, rows = pcap_rows(data, label['source_ip'], label['target_ip'])
            n = len(rows) // BLOCK
            blocks = [features(rows[i:i + BLOCK]) for i in range(0, n * BLOCK, BLOCK)]
            if not all(math.isfinite(v) and -1e-12 <= v <= 1 + 1e-12 for b in blocks for v in b.values()):
                raise ValueError('invalid normalized feature')
            result.append({'file': name, 'label': label['label'], 'packets': count,
                           'eligible_tcp': len(rows), 'complete_blocks': n, 'tail_packets': len(rows) % BLOCK,
                           'threshold_fast_alert': threshold_alert(rows, 10),
                           'threshold_slow_alert': threshold_alert(rows, 120)})
        return {'checksum_verified': True, 'model_evaluated': False,
                'captures': result, 'totals': {k: sum(r[k] for r in result) for k in
                    ('packets', 'eligible_tcp', 'complete_blocks', 'tail_packets')}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive')
    args = parser.parse_args()
    print(json.dumps(audit(args.archive), indent=2))
