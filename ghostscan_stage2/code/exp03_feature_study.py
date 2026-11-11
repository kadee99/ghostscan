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
                wellknown=float(np.mean(dp < 1024)),
                ephem=float(np.mean(dp >= 32768)),
                sport_share=float(pd.Series(df.sport.values).value_counts(normalize=True).iloc[0]),
                probe_like=float(np.mean(((syn == 1) & (ack == 0)) | np.isin(fl, [0, 1, 41]) | ((df.tlen.values == 0) & (ack == 1) & (df.rst.values == 0) & (df.syn.values == 0)))))
FEATS_ALL = ['uniq_dport','uniq_sport','ent_dport','syn_only','no_ack','rst','payload','weird_flags','wellknown','ephem','sport_share','probe_like']
FEATS = FEATS_ALL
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
scan_runs = [r for r in lab.run.unique() if r != 'benign_web']
def stream(run, src): return lab[(lab.run == run) & (lab.src == src)].sort_values('t').rename(columns={'ackf': 'ack_f'})
LB = {r: pd.DataFrame(blocks(stream(r, ATT))) for r in scan_runs}; BB = pd.DataFrame(blocks(stream('benign_web', BEN)))
rng = np.random.RandomState(7); bg = D[D.y == 0].group.unique(); rng.shuffle(bg); btest = set(bg[:int(.3 * len(bg))])
sets = {
 'v1 (all original)': ['uniq_dport','uniq_sport','ent_dport','syn_only','no_ack','rst','payload','weird_flags','wellknown'],
 'v2 (drop port-range, add probe_like)': ['uniq_dport','uniq_sport','ent_dport','syn_only','no_ack','rst','payload','probe_like','sport_share'],
 'v3 (v2 minus uniq_sport)': ['uniq_dport','ent_dport','syn_only','no_ack','rst','payload','probe_like'],
 'v4 (minimal behaviour)': ['uniq_dport','ent_dport','payload','probe_like'],
}
out = {}
for name, F in sets.items():
    pred = np.zeros(len(D), int)
    for tr, te in GroupKFold(5).split(D, D.y, D.group):
        pred[te] = mk().fit(D.iloc[tr][F], D.y.iloc[tr]).predict(D.iloc[te][F])
    cvf1 = f1_score(D.y, pred); cvrec = recall_score(D.y, pred); cvprec = precision_score(D.y, pred)
    loto = {}
    for t in ['nmap','unicornscan','hping','zmap','masscan']:
        tr = D[((D.y == 1) & (D.tool != t)) | ((D.y == 0) & ~D.group.isin(btest))]; te = D[((D.y == 1) & (D.tool == t)) | ((D.y == 0) & D.group.isin(btest))]
        p = mk().fit(tr[F], tr.y).predict(te[F]); loto[t] = round(float(recall_score(te.y, p)), 2)
    fin = mk().fit(D[F], D.y)
    det = {r: int(fin.predict(b[F]).sum()) for r, b in LB.items()}
    fa = int(fin.predict(BB[F]).sum())
    out[name] = dict(cv_prec=round(cvprec, 3), cv_rec=round(cvrec, 3), cv_f1=round(cvf1, 3), loto_recall=loto,
                     lab_runs_detected=f"{sum(v > 0 for v in det.values())}/{len(det)}",
                     lab_block_recall=round(sum(det.values()) / sum(len(b) for b in LB.values()), 3),
                     lab_missed=[r for r, v in det.items() if v == 0], lab_false_alarms=f"{fa}/{len(BB)}")
    print('\n==', name); print(json.dumps(out[name], indent=1))
json.dump(out, open('results/exp03_feature_study.json', 'w'), indent=1)
