"""Exp 02: baselines vs GhostScan.
 E1 threshold (Snort-style) detectors on lab scans, with time-dilated (slowed) scans
 E2 per-packet RF (Pittman 2023, trained on Bertoli) tested on OUR lab packets
 E3 GhostScan per-source block classifier: grouped CV, leave-one-tool-out, lab test
"""
import numpy as np, pandas as pd, json, warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import precision_score, recall_score, f1_score
N = 20                      # packets per per-source block
ATT, BEN, VIC = '192.168.56.10', '192.168.56.11', '192.168.56.104'
lab = pd.read_pickle('results/lab_packets.pkl'); lab = lab[lab.proto == 6]
R = {}

# ---------------- feature extractor (speed-independent, tool-agnostic) ----------------
def block_feats(df):
    """df: N consecutive TCP packets from ONE source. Features carry no rate / tool-fingerprint info."""
    dp = df.dport.values; n = len(df)
    c = pd.Series(dp).value_counts(normalize=True).values
    ent = float(-(c * np.log2(c)).sum() / np.log2(n))
    ack = df.ack_f.values; syn = df.syn.values; fl = df['flags'].values
    return dict(uniq_dport=len(set(dp)) / n, uniq_sport=df.sport.nunique() / n, ent_dport=ent,
                syn_only=float(np.mean((syn == 1) & (ack == 0))), no_ack=float(np.mean(ack == 0)),
                rst=float(np.mean(df.rst.values)), payload=float(np.mean(df.tlen.values > 0)),
                weird_flags=float(np.mean(np.isin(fl, [0, 1, 41]))),    # NULL, FIN, Xmas(FIN|PSH|URG)
                wellknown=float(np.mean(dp < 1024)))
FEATS = ['uniq_dport','uniq_sport','ent_dport','syn_only','no_ack','rst','payload','weird_flags','wellknown']
def blocks(df, n=N):
    out = []
    for i in range(0, len(df) - n + 1, n):
        b = df.iloc[i:i + n]; f = block_feats(b); f['t_end'] = b.t.iloc[-1] - df.t.iloc[0]; out.append(f)
    return out

# ---------------- Bertoli per-source streams ----------------
cols = ['frame_info.time_epoch','ip.src','tcp.srcport','tcp.dstport','tcp.flags.syn','tcp.flags.ack','tcp.flags.fin',
        'tcp.flags.reset','tcp.flags.push','tcp.flags.urg','tcp.len','tcp.flags']
ren = {'frame_info.time_epoch':'t','ip.src':'src','tcp.srcport':'sport','tcp.dstport':'dport','tcp.flags.syn':'syn',
       'tcp.flags.ack':'ack_f','tcp.flags.fin':'fin','tcp.flags.reset':'rst','tcp.flags.push':'psh','tcp.flags.urg':'urg',
       'tcp.len':'tlen','tcp.flags':'flags'}
def load(p):
    d = pd.read_csv(p, usecols=cols, low_memory=False).rename(columns=ren)
    d = d[d.dport.notna() & d.src.notna()].copy()
    d['flags'] = d['flags'].apply(lambda x: int(str(x), 16) if isinstance(x, str) else int(x)); d['tlen'] = d.tlen.fillna(0)
    return d.sort_values('t')
A = load('base/data/bertoli_lan_attack_dataset.csv'); B = load('base/data/bertoli_lan_bonafide_dataset_20191121.csv.gz')
labs = pd.read_csv('base/data/bertoli_lan_attack_labels.csv'); tool = dict(zip(labs.ip, labs.label.str.split('_').str[0]))
rows = []
for s, g in A[A.src.isin(tool)].groupby('src'):
    for f in blocks(g): rows.append({**f, 'y': 1, 'group': s, 'tool': tool[s]})
for s, g in B.groupby('src'):
    if len(g) >= N:
        for f in blocks(g): rows.append({**f, 'y': 0, 'group': s, 'tool': 'benign'})
D = pd.DataFrame(rows); R['bertoli_blocks'] = dict(scan=int(D.y.sum()), benign=int((1 - D.y).sum()))
print('Bertoli blocks:', R['bertoli_blocks'])
mk = lambda: RandomForestClassifier(n_estimators=200, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)
met = lambda y, p: dict(prec=precision_score(y, p, zero_division=0), rec=recall_score(y, p, zero_division=0), f1=f1_score(y, p, zero_division=0))

# E3a grouped 5-fold CV (no source appears in both train and test)
pred = np.zeros(len(D), int)
for tr, te in GroupKFold(5).split(D, D.y, D.group):
    pred[te] = mk().fit(D.iloc[tr][FEATS], D.y.iloc[tr]).predict(D.iloc[te][FEATS])
R['ghostscan_grouped_cv'] = met(D.y, pred); print('GhostScan grouped CV:', {k: round(v, 4) for k, v in R['ghostscan_grouped_cv'].items()})

# E3b leave-one-tool-out (blocks); benign split by source 70/30
rng = np.random.RandomState(7); bg = D[D.y == 0].group.unique(); rng.shuffle(bg); btest = set(bg[:int(.3 * len(bg))])
loto = {}
for t in ['nmap','unicornscan','hping','zmap','masscan']:
    tr = D[((D.y == 1) & (D.tool != t)) | ((D.y == 0) & ~D.group.isin(btest))]
    te = D[((D.y == 1) & (D.tool == t)) | ((D.y == 0) & D.group.isin(btest))]
    m = mk().fit(tr[FEATS], tr.y); p = m.predict(te[FEATS])
    loto[t] = dict(recall=float(recall_score(te.y, p)), fpr=float(((p == 1) & (te.y == 0)).sum() / (te.y == 0).sum()))
R['ghostscan_leave_one_tool_out'] = loto
print('GhostScan leave-one-tool-out:'); print(pd.DataFrame(loto).T.round(3))
final = mk().fit(D[FEATS], D.y)
imp = pd.Series(final.feature_importances_, FEATS).sort_values(ascending=False); R['ghostscan_importance'] = imp.round(3).to_dict()

# ---------------- lab streams ----------------
scan_runs = [r for r in lab.run.unique() if r != 'benign_web']
def stream(run, src): return lab[(lab.run == run) & (lab.src == src)].sort_values('t').rename(columns={'ackf': 'ack_f'})
# E3c GhostScan on lab (blocks)
lab_res = {}
for r in scan_runs:
    bl = blocks(stream(r, ATT)); X = pd.DataFrame(bl)
    lab_res[r] = dict(blocks=len(X), flagged=int(final.predict(X[FEATS]).sum()), t_first_alert=float(X.t_end[final.predict(X[FEATS]) == 1].min()) if len(X) and final.predict(X[FEATS]).any() else None)
bl = pd.DataFrame(blocks(stream('benign_web', BEN))); fp = int(final.predict(bl[FEATS]).sum())
R['ghostscan_lab'] = dict(runs=lab_res, benign_blocks=len(bl), benign_false_alarms=fp)
print('\nGhostScan on LAB: scan runs with >=1 alert:', sum(v['flagged'] > 0 for v in lab_res.values()), '/', len(lab_res),
      '| block recall:', round(sum(v['flagged'] for v in lab_res.values()) / sum(v['blocks'] for v in lab_res.values()), 3),
      '| benign false alarms:', fp, '/', len(bl))

# ---------------- E1 threshold baselines with time dilation ----------------
def first_alert(ts, ports, k, win, thr):
    """sliding window: alert when >= thr distinct dports within `win` seconds (timestamps dilated by k)."""
    t = (ts - ts[0]) * k; j = 0
    for i in range(len(t)):
        while t[i] - t[j] > win: j += 1
        if len(set(ports[j:i + 1])) >= thr: return t[i]
    return None
rules = {'Threshold-fast (>=15 ports/10s)': (10, 15), 'Threshold-slow (>=15 ports/120s)': (120, 15)}
KS = [1, 5, 20, 100]
base = {r: {k: [] for k in KS} for r in rules}; gs_delay = {k: [] for k in KS}
for r in scan_runs:
    s = stream(r, ATT); ts = s.t.values; pr = s.dport.values
    for name, (w, th) in rules.items():
        for k in KS: base[name][k].append(first_alert(ts, pr, k, w, th))
    bl = pd.DataFrame(blocks(s)); ok = final.predict(bl[FEATS]) == 1
    for k in KS: gs_delay[k].append(float(bl.t_end[ok].min() * k) if ok.any() else None)
tab = []
for k in KS:
    row = {'slowdown_x': k, 'avg_probe_gap_s_for_delay3s_runs': round(3 * k, 1)}
    for name in rules: row[name] = f"{sum(x is not None for x in base[name][k])}/{len(scan_runs)}"
    row['GhostScan'] = f"{sum(x is not None for x in gs_delay[k])}/{len(scan_runs)}"
    row['GhostScan median delay (s)'] = round(float(np.median([x for x in gs_delay[k] if x is not None])), 1)
    tab.append(row)
T = pd.DataFrame(tab); R['time_dilation'] = tab
print('\nSCAN RUNS DETECTED (of', len(scan_runs), ') as scans are slowed down:'); print(T.to_string(index=False))
# benign false alarms for threshold rules
bs = stream('benign_web', BEN); R['threshold_benign_alarm'] = {n: first_alert(bs.t.values, bs.dport.values, 1, w, th) is not None for n, (w, th) in rules.items()}
print('Threshold false alarms on benign lab traffic:', R['threshold_benign_alarm'])

# ---------------- E2 per-packet RF (Pittman) on OUR lab packets ----------------
full = pd.read_csv('base/full_data.csv').fillna(0); full['scan'] = (full.label != 'bonafide').astype(int)
pf = [c for c in full.columns if c not in ('label', 'scan')]
m = {'ip.id':'ipid','ip.flags.df':'df','ip.ttl':'ttl','ip.checksum':'ipchk','ip.len':'iplen','ip.dsfield':'tos','tcp.srcport':'sport',
     'tcp.dstport':'dport','tcp.seq':'seq','tcp.ack':'ack','tcp.len':'tlen','tcp.hdr_len':'hdrlen','tcp.flags.fin':'fin','tcp.flags.syn':'syn',
     'tcp.flags.reset':'rst','tcp.flags.push':'psh','tcp.flags.ack':'ackf','tcp.flags.urg':'urg','tcp.flags.cwr':'cwr',
     'tcp.window_size':'win','tcp.checksum':'tchk','tcp.urgent_pointer':'urgp','tcp.options.mss_val':'mss'}
rfp = RandomForestClassifier(n_estimators=100, max_depth=10, class_weight='balanced', random_state=42, n_jobs=-1).fit(full[pf], full.scan)
L = lab[lab.src.isin([ATT, BEN])].copy(); L['y'] = (L.src == ATT).astype(int)
L['pred'] = rfp.predict(L[[m[c] for c in pf]].values)
pp = L.groupby('run').apply(lambda g: pd.Series(dict(pkts=len(g), flagged=int(g.pred.sum()))))
sc = L[L.y == 1]; bn = L[L.y == 0]
R['perpacket_rf_on_lab'] = dict(scan_packet_recall=float(sc.pred.mean()), benign_false_alarm_rate=float(bn.pred.mean()),
                                per_run_recall={r: float(g.pred.mean()) for r, g in sc.groupby('run')})
print('\nPER-PACKET RF (Pittman, trained on Bertoli) on OUR lab packets:')
print(' scan-packet recall:', round(sc.pred.mean(), 3), '| benign false-alarm rate:', round(bn.pred.mean(), 3))
print(pd.Series(R['perpacket_rf_on_lab']['per_run_recall']).round(2).to_string())
json.dump(R, open('results/exp02.json', 'w'), indent=1, default=str)
