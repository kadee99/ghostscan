"""Exp 07a: existing per-packet ML methods (Pittman-style features): RF, DT, gradient boosting, SVM."""
import pandas as pd, numpy as np, json, warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score
ATT, BEN = '192.168.56.10', '192.168.56.11'
d = pd.read_csv('base/full_data.csv').fillna(0); d['scan'] = (d.label != 'bonafide').astype(int); d['tool'] = d.label.str.split('_').str[0]
pf = [c for c in d.columns if c not in ('label', 'scan', 'tool')]
M = {'RF': lambda: RandomForestClassifier(n_estimators=100, max_depth=10, class_weight='balanced', random_state=42, n_jobs=-1),
     'DT': lambda: DecisionTreeClassifier(max_depth=10, class_weight='balanced', random_state=42),
     'GB': lambda: HistGradientBoostingClassifier(max_depth=6, max_iter=100, random_state=42),
     'SVM': lambda: make_pipeline(StandardScaler(), SVC(kernel='rbf', class_weight='balanced'))}
def fit(name, X, y):
    if name == 'SVM' and len(X) > 15000:                       # SVM is O(n^2): 15k random subsample
        i = np.random.RandomState(0).choice(len(X), 15000, replace=False); X, y = X.iloc[i], y.iloc[i]
    return M[name]().fit(X, y)
m = {'ip.id':'ipid','ip.flags.df':'df','ip.ttl':'ttl','ip.checksum':'ipchk','ip.len':'iplen','ip.dsfield':'tos','tcp.srcport':'sport','tcp.dstport':'dport','tcp.seq':'seq','tcp.ack':'ack','tcp.len':'tlen','tcp.hdr_len':'hdrlen','tcp.flags.fin':'fin','tcp.flags.syn':'syn','tcp.flags.reset':'rst','tcp.flags.push':'psh','tcp.flags.ack':'ackf','tcp.flags.urg':'urg','tcp.flags.cwr':'cwr','tcp.window_size':'win','tcp.checksum':'tchk','tcp.urgent_pointer':'urgp','tcp.options.mss_val':'mss'}
def lab(p):
    L = pd.read_pickle(p); L = L[(L.proto == 6) & L.src.isin([ATT, BEN])]; return pd.DataFrame(L[[m[c] for c in pf]].values, columns=pf), (L.src == ATT).astype(int).values
LX = [lab('results/lab_packets.pkl'), lab('results/lab2_packets.pkl')]
Xtr, Xte, ytr, yte = train_test_split(d[pf], d.scan, test_size=.3, random_state=1)
ben = d[d.tool == 'bonafide']; btr, bte = train_test_split(ben, test_size=.3, random_state=1)
R = {}
for n in M:
    mod = fit(n, Xtr, ytr); p = mod.predict(Xte); r = dict(acc=round(accuracy_score(yte, p), 4), f1=round(f1_score(yte, p), 4)); loto = {}
    for t in ['nmap', 'unicornscan', 'hping', 'zmap', 'masscan']:
        tr = pd.concat([btr, d[(d.tool != 'bonafide') & (d.tool != t)]]); te = pd.concat([bte, d[d.tool == t]])
        pr = fit(n, tr[pf], tr.scan).predict(te[pf]); loto[t] = round(float(pr[te.scan.values == 1].mean()), 3)
    r['loto_recall'] = loto; r['loto_mean'] = round(float(np.mean(list(loto.values()))), 3)
    for k, (X, y) in zip(['lab1', 'lab2_real_slow'], LX):
        pr = mod.predict(X); r[k] = dict(scan_pkt_recall=round(float(pr[y == 1].mean()), 3), benign_fpr=round(float(pr[y == 0].mean()), 3))
    R[n] = r; print(n, json.dumps(r), flush=True)
json.dump(R, open('results/exp07a_perpacket_ml.json', 'w'), indent=1)
