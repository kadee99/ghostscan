"""Exp 05: two principled fixes, judged on Bertoli (grouped CV + leave-one-tool-out) FIRST, lab data second.
 fix A: probe_strict = SYN-only / NULL / FIN / Xmas fraction (bare ACKs are not scan probes)
 fix B: retransmission augmentation of TRAIN scan streams (random exact-duplicate probes, rates 10/20/30%)"""
from ghostscan_lib import *
import json
mk = lambda: RandomForestClassifier(n_estimators=300, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)
st = B.groupby('src').apply(lambda g: pd.Series(dict(ud=g.dport.nunique(), so=float(((g.syn == 1) & (g.ack_f == 0) & (g.tlen == 0)).mean()))))
noisy = set(st[(st.ud >= 100) & (st.so >= 0.8)].index); D = D[~((D.y == 0) & D.group.isin(noisy))].reset_index(drop=True)
# ---- augmentation set (scan sources only) ----
rng = np.random.RandomState(11); rows = []
for s_, g in A[A.src.isin(tool)].groupby('src'):
    g = g.reset_index(drop=True)
    for p in (0.10, 0.20, 0.30):
        d = g[rng.rand(len(g)) < p].copy(); gg = pd.concat([g.assign(o=np.arange(len(g))), d.assign(o=d.index + 0.5)]).sort_values('o')
        for f in blocks(gg): rows.append({**f, 'y': 1, 'group': s_, 'tool': tool[s_]})
DA = pd.DataFrame(rows); print('augmented scan blocks:', len(DA))
# ---- lab data ----
def lab_streams(pkl):
    L = pd.read_pickle(pkl); L = L[L.proto == 6]; return L
L1, L2 = lab_streams('results/lab_packets.pkl'), lab_streams('results/lab2_packets.pkl')
def lblocks(L, run, src): return pd.DataFrame(blocks(L[(L.run == run) & (L.src == src)].sort_values('t').rename(columns={'ackf': 'ack_f'})))
runs1 = [r for r in L1.run.unique() if r != 'benign_web']; runs2 = [r for r in L2.run.unique() if r != 'benign_mixed']
LB1 = {r: lblocks(L1, r, ATT) for r in runs1}; BN1 = lblocks(L1, 'benign_web', BEN)
LB2 = {r: lblocks(L2, r, ATT) for r in runs2}; BN2 = lblocks(L2, 'benign_mixed', BEN)
def evaluate(name, F, aug):
    oof = np.zeros(len(D))
    for tr, te in GroupKFold(5).split(D, D.y, D.group):
        trD = D.iloc[tr]
        if aug: trD = pd.concat([trD, DA[DA.group.isin(set(trD.group))]])
        oof[te] = mk().fit(trD[F], trD.y).predict_proba(D.iloc[te][F])[:, 1]
    best = None
    for th in np.arange(0.05, 0.96, 0.01):
        p = oof >= th; fpr = (p & (D.y == 0)).sum() / (D.y == 0).sum(); rec = (p & (D.y == 1)).sum() / (D.y == 1).sum()
        if fpr <= 0.05 and (best is None or rec > best[1]): best = (float(th), float(rec), float(fpr))
    TH = best[0]; p = oof >= TH
    cv = dict(th=round(TH, 2), prec=round(precision_score(D.y, p), 3), rec=round(recall_score(D.y, p), 3), f1=round(f1_score(D.y, p), 3), fpr=round(best[2], 3))
    rng2 = np.random.RandomState(7); bg = D[D.y == 0].group.unique(); rng2.shuffle(bg); btest = set(bg[:int(.3 * len(bg))]); loto = {}
    for t in ['nmap', 'unicornscan', 'hping', 'zmap', 'masscan']:
        tr = D[((D.y == 1) & (D.tool != t)) | ((D.y == 0) & ~D.group.isin(btest))]; te = D[((D.y == 1) & (D.tool == t)) | ((D.y == 0) & D.group.isin(btest))]
        if aug: tr = pd.concat([tr, DA[DA.tool != t]])
        pr = mk().fit(tr[F], tr.y).predict_proba(te[F])[:, 1] >= TH; loto[t] = round(float(pr[te.y.values == 1].mean()), 2)
    trF = pd.concat([D, DA]) if aug else D; fin = mk().fit(trF[F], trF.y)
    d1 = {r: int((fin.predict_proba(b[F])[:, 1] >= TH).sum()) for r, b in LB1.items() if len(b)}; fa1 = int((fin.predict_proba(BN1[F])[:, 1] >= TH).sum())
    d2 = {r: int((fin.predict_proba(b[F])[:, 1] >= TH).sum()) for r, b in LB2.items() if len(b)}; fa2 = int((fin.predict_proba(BN2[F])[:, 1] >= TH).sum())
    res = dict(cv=cv, loto=loto, lab1_runs=f"{sum(v > 0 for v in d1.values())}/{len(runs1)}", lab1_fa=f"{fa1}/{len(BN1)}",
               lab2_slow_real=f"{sum(v > 0 for v in d2.values())}/{len(runs2)}", lab2_fa=f"{fa2}/{len(BN2)}", lab2_missed=[r for r, v in d2.items() if v == 0])
    print(f"\n== {name}\n", json.dumps(res)); return res
if __name__ == '__main__':
  base = ['uniq_dport', 'ent_dport', 'payload', 'probe_like']; strict = ['uniq_dport', 'ent_dport', 'payload', 'probe_strict']
  out = {'base v4': evaluate('base v4 (current)', base, False), 'A: strict probes': evaluate('A: strict probes', strict, False),
         'B: augmentation': evaluate('B: retrans augmentation', base, True), 'A+B': evaluate('A+B', strict, True)}
  json.dump(out, open('results/exp05_fixes.json', 'w'), indent=1)
