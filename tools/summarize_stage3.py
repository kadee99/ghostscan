"""Verify archived Stage 3 counts and summarize uncertainty, using only Python stdlib.

This operates on saved JSON, not raw captures or newly generated predictions.
"""
import argparse
import json
import math
from pathlib import Path
from statistics import mean


def counts(rows):
    result = {key: 0 for key in ('tp', 'tn', 'fp', 'fn')}
    for row in rows:
        for key in result:
            value = row[key]
            if type(value) is not int or value < 0:
                raise ValueError(f'invalid confusion count: {key}')
            result[key] += value
    return result


def ratio(a, b):
    return a / b if b else None


def measures(c):
    tp, tn, fp, fn = (c[k] for k in ('tp', 'tn', 'fp', 'fn'))
    return dict(precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn), fpr=ratio(fp, fp+tn))


def wilson(k, n):
    """Two-sided 95% Wilson interval; assumes independent Bernoulli observations."""
    if not (0 <= k <= n and n > 0):
        raise ValueError('invalid binomial counts')
    z = 1.959963984540054
    p = k/n
    den = 1+z*z/n
    mid = (p+z*z/(2*n))/den
    half = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [max(0., mid-half), min(1., mid+half)]


def summarize(data):
    folds = data['nested_grouped_cv']
    held = data['held_out_tool']
    if not folds or not held:
        raise ValueError('missing evaluation folds')
    pooled = counts(folds)
    if sum(pooled.values()) != data['original_blocks']:
        raise ValueError('outer-fold count does not match original block count')
    for row in [*folds, *held.values()]:
        c = counts([row])
        for metric, value in measures(c).items():
            # sklearn records 0 for undefined precision; preserve that convention.
            if not math.isclose(row[metric], value if value is not None else 0., abs_tol=1e-9):
                raise ValueError(f'archived {metric} inconsistent with confusion counts')
        if not 0 <= row['roc_auc'] <= 1:
            raise ValueError('invalid ROC-AUC')
    captures = data['round3']['captures']
    actual = dict(tp=0, tn=0, fp=0, fn=0)
    scan_blocks = benign_blocks = scan_flagged = benign_flagged = missing = 0
    names = set()
    for row in captures:
        if row['file'] in names or row['label'] not in ('scan', 'benign'):
            raise ValueError('duplicate capture or invalid label')
        names.add(row['file'])
        n, k = row['blocks'], row['flagged']
        if type(n) is not int or type(k) is not int or not 0 <= k <= n:
            raise ValueError('invalid block counts')
        if row['scorable'] != bool(n) or row['alert'] != bool(k):
            raise ValueError('inconsistent capture status')
        delay = row['first_alert_s']
        if (k and (delay is None or not math.isfinite(delay) or delay < 0)) or (not k and delay is not None):
            raise ValueError('inconsistent first alert')
        if row['label'] == 'scan':
            scan_blocks += n; scan_flagged += k
        else:
            benign_blocks += n; benign_flagged += k
        if not n:
            missing += 1
        else:
            actual[('tp' if k else 'fn') if row['label'] == 'scan' else ('fp' if k else 'tn')] += 1
    r = data['round3']
    if actual != counts([r['capture_metrics']]) or missing != r['unscorable']:
        raise ValueError('capture metrics inconsistent with individual records')
    for metric, value in measures(actual).items():
        if not math.isclose(r['capture_metrics'][metric], value if value is not None else 0., abs_tol=1e-9):
            raise ValueError(f'archived capture {metric} inconsistent with confusion counts')
    if scan_blocks+benign_blocks != r['inventory']['complete_blocks']:
        raise ValueError('block count disagrees with inventory')
    if 20*(scan_blocks+benign_blocks)+r['inventory']['tail_packets'] != r['inventory']['eligible_tcp']:
        raise ValueError('packet count disagrees with inventory')
    return dict(nested=dict(**pooled, **measures(pooled), mean_fold_roc_auc=mean(f['roc_auc'] for f in folds),
                            folds_over_fpr_cap=sum(f['fpr']>.05 for f in folds), folds=len(folds)),
                held_out=dict(macro_recall=mean(f['recall'] for f in held.values()),
                              macro_roc_auc=mean(f['roc_auc'] for f in held.values()), tools=len(held)),
                round3=dict(**actual, unscorable=missing, scan_associated_blocks=scan_blocks,
                            scan_associated_blocks_flagged=scan_flagged, benign_blocks=benign_blocks,
                            benign_blocks_flagged=benign_flagged,
                            capture_recall_wilson95=wilson(actual['tp'],actual['tp']+actual['fn']),
                            capture_fpr_wilson95=wilson(actual['fp'],actual['fp']+actual['tn']),
                            benign_block_fpr_wilson95=wilson(benign_flagged,benign_blocks)),
                caveat='Intervals assume independent observations; captures share a lab and blocks share streams, so intervals are illustrative, not deployment guarantees.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(json.loads(args.input.read_text(encoding='utf-8'))), indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
