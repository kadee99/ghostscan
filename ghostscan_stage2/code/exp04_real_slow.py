"""Exp 04: REAL slow scans (nmap --scan-delay 20s, 30 ports) + richer benign traffic (round-2 capture).
Detectors are frozen: GhostScan trained on Bertoli only, threshold 0.36 chosen by grouped CV (see ghostscan_final.py)."""
from ghostscan_lib import *
import json
mk = lambda: RandomForestClassifier(n_estimators=300, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)
TH = json.load(open('results/final.json'))['threshold']; F = FEATS
# same label-noise cleaning as ghostscan_final.py
st = B.groupby('src').apply(lambda g: pd.Series(dict(ud=g.dport.nunique(), so=float(((g.syn == 1) & (g.ack_f == 0) & (g.tlen == 0)).mean()))))
noisy = set(st[(st.ud >= 100) & (st.so >= 0.8)].index); D = D[~((D.y == 0) & D.group.isin(noisy))].reset_index(drop=True)
final = mk().fit(D[F], D.y)
L2 = pd.read_pickle('results/lab2_packets.pkl'); L2 = L2[L2.proto == 6]
def stream(run, s_): return L2[(L2.run == run) & (L2.src == s_)].sort_values('t').rename(columns={'ackf': 'ack_f'})
def first_alert(ts, ports, win, thr):
    t = ts - ts[0]; j = 0
    for i in range(len(t)):
        while t[i] - t[j] > win: j += 1
        if len(set(ports[j:i + 1])) >= thr: return float(t[i])
    return None
out = {}; print(f"threshold {TH:.2f}\n")
for r in sorted(L2.run.unique()):
    if r == 'benign_mixed': continue
    s = stream(r, ATT); ts, pr = s.t.values, s.dport.values
    bl = pd.DataFrame(blocks(s)); flagged = (final.predict_proba(bl[F])[:, 1] >= TH) if len(bl) else np.array([])
    out[r] = dict(scan_pkts=len(s), distinct_ports=int(s.dport.nunique()), duration_s=round(float(ts[-1] - ts[0]), 1), blocks=len(bl),
                  ghostscan_flagged=int(flagged.sum()), ghostscan_first_alert_s=float(bl.t_end[flagged].min()) if flagged.any() else None,
                  threshold_fast_alert=first_alert(ts, pr, 10, 15), threshold_slow_alert=first_alert(ts, pr, 120, 15),
                  block_probs=[round(float(x), 2) for x in final.predict_proba(bl[F])[:, 1]] if len(bl) else [])
print(pd.DataFrame(out).T.to_string())
# benign (richer): per-source blocks from .11
bs = stream('benign_mixed', BEN); bb = pd.DataFrame(blocks(bs)); pb = final.predict_proba(bb[F])[:, 1]
out['benign'] = dict(tcp_pkts=len(bs), blocks=len(bb), false_alarms=int((pb >= TH).sum()), max_prob=round(float(pb.max()), 2),
                     dports=sorted(int(x) for x in bs.dport.unique())[:8],
                     thr_fast_alarm=first_alert(bs.t.values, bs.dport.values, 10, 15) is not None, thr_slow_alarm=first_alert(bs.t.values, bs.dport.values, 120, 15) is not None)
print('\nBENIGN (web+404+ssh+ping mix):', out['benign'])
# per-packet RF (base paper) on the real slow scans + benign
full = pd.read_csv('base/full_data.csv').fillna(0); full['scan'] = (full.label != 'bonafide').astype(int); pf = [c for c in full.columns if c not in ('label', 'scan')]
m = {'ip.id':'ipid','ip.flags.df':'df','ip.ttl':'ttl','ip.checksum':'ipchk','ip.len':'iplen','ip.dsfield':'tos','tcp.srcport':'sport','tcp.dstport':'dport','tcp.seq':'seq','tcp.ack':'ack','tcp.len':'tlen','tcp.hdr_len':'hdrlen','tcp.flags.fin':'fin','tcp.flags.syn':'syn','tcp.flags.reset':'rst','tcp.flags.push':'psh','tcp.flags.ack':'ackf','tcp.flags.urg':'urg','tcp.flags.cwr':'cwr','tcp.window_size':'win','tcp.checksum':'tchk','tcp.urgent_pointer':'urgp','tcp.options.mss_val':'mss'}
rfp = RandomForestClassifier(n_estimators=100, max_depth=10, class_weight='balanced', random_state=42, n_jobs=-1).fit(full[pf], full.scan)
X = L2[L2.src.isin([ATT, BEN])].copy(); X['pred'] = rfp.predict(X[[m[c] for c in pf]].values)
pp = {r: round(float(g.pred.mean()), 3) for r, g in X[X.src == ATT].groupby('run')}; out['perpacket_rf'] = dict(scan_recall=pp, benign_false_alarm_rate=round(float(X[X.src == BEN].pred.mean()), 3))
print('PER-PACKET RF (base paper) on real slow scans:', out['perpacket_rf'])
json.dump(out, open('results/exp04_real_slow.json', 'w'), indent=1, default=str)
