"""Exp 07a2: stability of per-packet ML on OUR lab data. 5 random 70% training samples per model.
Scan 'detected' = any 20-packet block of the attacker stream with >=50% packets flagged (same block unit as GhostScan)."""
import pandas as pd, numpy as np, json, warnings; warnings.filterwarnings('ignore')
from exp07a_perpacket_ml_lib import *
L1 = pd.read_pickle('results/lab_packets.pkl'); L1 = L1[L1.proto == 6]; L2 = pd.read_pickle('results/lab2_packets.pkl'); L2 = L2[L2.proto == 6]
def runs(L, benign_run):
    out = {}
    for r in L.run.unique():
        src = BEN if r == benign_run else ATT; g = L[(L.run == r) & (L.src == src)].sort_values('t')
        out[r] = (pd.DataFrame(g[[m[c] for c in pf]].values, columns=pf), r == benign_run)
    return out
R1, R2 = runs(L1, 'benign_web'), runs(L2, 'benign_mixed')
def block_flags(pred, n=20): return [pred[i:i + n].mean() >= 0.5 for i in range(0, len(pred) - n + 1, n)]
res = {k: dict(pkt_recall=[], lab1=[], lab1_fa=[], lab2=[], lab2_fa=[]) for k in M}
for seed in range(5):
    tr_idx = np.random.RandomState(seed).rand(len(d)) < 0.7; Xs, ys = d.loc[tr_idx, pf], d.loc[tr_idx, 'scan']
    for n in M:
        if n == 'SVM': i = np.random.RandomState(seed).choice(len(Xs), 15000, replace=False); mod = M[n]().fit(Xs.iloc[i], ys.iloc[i])
        else: mod = M[n]().fit(Xs, ys)
        pr1 = {r: (mod.predict(X), b) for r, (X, b) in R1.items()}; pr2 = {r: (mod.predict(X), b) for r, (X, b) in R2.items()}
        scan_pk = np.concatenate([p for p, b in list(pr1.values()) + list(pr2.values()) if not b]); res[n]['pkt_recall'].append(float(scan_pk.mean()))
        res[n]['lab1'].append(sum(any(block_flags(p)) for p, b in pr1.values() if not b)); res[n]['lab1_fa'].append(sum(sum(block_flags(p)) for p, b in pr1.values() if b))
        res[n]['lab2'].append(sum(any(block_flags(p)) for p, b in pr2.values() if not b)); res[n]['lab2_fa'].append(sum(sum(block_flags(p)) for p, b in pr2.values() if b))
    print('seed', seed, 'done', flush=True)
summ = {n: dict(pkt_recall_mean=round(float(np.mean(v['pkt_recall'])), 3), pkt_recall_range=[round(min(v['pkt_recall']), 3), round(max(v['pkt_recall']), 3)],
                lab1_detected_per_seed=v['lab1'], lab2_detected_per_seed=v['lab2'], benign_block_false_alarms=[a + b for a, b in zip(v['lab1_fa'], v['lab2_fa'])]) for n, v in res.items()}
print(json.dumps(summ, indent=1, default=int)); json.dump(summ, open('results/exp07a2_perpacket_seeds.json', 'w'), indent=1, default=int)
