"""Exp 01: reproduce Pittman (2023) RF baseline, then stress it.
 (a) random 70/30 split (as in the paper)
 (b) leave-one-scan-tool-out: train without tool T, test on T
 (c) feature importance
"""
import pandas as pd, numpy as np, json
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

d = pd.read_csv('base/full_data.csv').fillna(0)
d['scan'] = (d.label != 'bonafide').astype(int)
d['tool'] = d.label.str.split('_').str[0]          # bonafide, nmap, masscan, ...
feats = [c for c in d.columns if c not in ('label', 'scan', 'tool')]
rf = lambda: RandomForestClassifier(n_estimators=100, max_depth=10, class_weight='balanced',
                                    random_state=42, n_jobs=-1)
def metrics(y, p):
    return dict(acc=accuracy_score(y, p), prec=precision_score(y, p, zero_division=0),
                rec=recall_score(y, p, zero_division=0), f1=f1_score(y, p, zero_division=0))

out = {}
# (a) paper-style random split
Xtr, Xte, ytr, yte = train_test_split(d[feats], d.scan, test_size=0.3, random_state=1)
m = rf().fit(Xtr, ytr); out['random_split'] = metrics(yte, m.predict(Xte))
imp = pd.Series(m.feature_importances_, feats).sort_values(ascending=False)
out['top_features'] = imp.head(8).round(3).to_dict()

# (b) leave-one-tool-out (benign packets split randomly so only the scan tool is unseen)
ben = d[d.tool == 'bonafide']; btr, bte = train_test_split(ben, test_size=0.3, random_state=1)
lo = {}
for t in ['nmap', 'masscan', 'unicornscan', 'zmap', 'hping']:
    sc = d[d.tool == t]; others = d[(d.tool != 'bonafide') & (d.tool != t)]
    tr = pd.concat([btr, others]); te = pd.concat([bte, sc])
    mm = rf().fit(tr[feats], tr.scan)
    lo[t] = metrics(te.scan, mm.predict(te[feats]))
out['leave_one_tool_out'] = lo
json.dump(out, open('results/exp01.json', 'w'), indent=1)

print('RANDOM SPLIT (paper-style):', {k: round(v, 4) for k, v in out['random_split'].items()})
print('TOP FEATURES:', out['top_features'])
print('\nLEAVE-ONE-TOOL-OUT  (recall = % of unseen-tool scan packets caught)')
print(pd.DataFrame(lo).T.round(3))
