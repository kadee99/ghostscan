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
                probe_strict=float(np.mean(((syn == 1) & (ack == 0)) | np.isin(fl, [0, 1, 41]))),
                ephem=float(np.mean(dp >= 32768)),
                sport_share=float(pd.Series(df.sport.values).value_counts(normalize=True).iloc[0]),
                probe_like=float(np.mean(((syn == 1) & (ack == 0)) | np.isin(fl, [0, 1, 41]) | ((df.tlen.values == 0) & (ack == 1) & (df.rst.values == 0) & (df.syn.values == 0)))))
FEATS_ALL = ['uniq_dport','uniq_sport','ent_dport','syn_only','no_ack','rst','payload','weird_flags','wellknown','ephem','sport_share','probe_like']
FEATS = ['uniq_dport','ent_dport','payload','probe_like']   # GhostScan final: 4 tool-agnostic behaviour features
import os
DEDUP = os.environ.get('GS_DEDUP') == '1'
def blocks(df, n=N):
    out = []
    if DEDUP: df = df.drop_duplicates(subset=['dport', 'sport', 'flags'])   # drop retransmissions (exact repeats)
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

