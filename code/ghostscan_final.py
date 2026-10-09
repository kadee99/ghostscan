"""GhostScan final pipeline: threshold chosen on Bertoli CV only (never on lab data)."""
from ghostscan_lib import *
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
mk = lambda: RandomForestClassifier(n_estimators=300, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)
F = FEATS
# --- label-noise audit: 'bonafide' sources that are clearly scanning at STREAM level (>=100 distinct dports, >=80% SYN-only/no-payload)
st = B.groupby('src').apply(lambda g: pd.Series(dict(n=len(g), ud=g.dport.nunique(), so=float(((g.syn == 1) & (g.ack_f == 0) & (g.tlen == 0)).mean()))))
noisy = set(st[(st.ud >= 100) & (st.so >= 0.8)].index)
R_noise = dict(noisy_sources=len(noisy), blocks_removed=int(D[(D.y == 0) & D.group.isin(noisy)].shape[0]), benign_blocks_before=int((D.y == 0).sum()))
print('label-noise audit:', R_noise)
D = D[~((D.y == 0) & D.group.isin(noisy))].reset_index(drop=True)
# 1) out-of-fold probabilities (no source in both train and test) -> choose threshold: max recall s.t. benign FPR <= 5%
oof = np.zeros(len(D))
for tr, te in GroupKFold(5).split(D, D.y, D.group): oof[te] = mk().fit(D.iloc[tr][F], D.y.iloc[tr]).predict_proba(D.iloc[te][F])[:, 1]
best = None
for th in np.arange(0.05, 0.96, 0.01):
    p = oof >= th; fpr = (p & (D.y == 0)).sum() / (D.y == 0).sum(); rec = (p & (D.y == 1)).sum() / (D.y == 1).sum()
    if fpr <= 0.05 and (best is None or rec > best[1]): best = (th, rec, fpr)
TH = float(best[0]); p = oof >= TH
R = dict(label_noise=R_noise, threshold=TH, cv=dict(precision=precision_score(D.y, p), recall=recall_score(D.y, p), f1=f1_score(D.y, p), fpr=float(((p) & (D.y == 0)).sum() / (D.y == 0).sum())))
print(f"chosen threshold {TH:.2f} | grouped-CV: {({k: round(v,3) for k,v in R['cv'].items()})}")

# 2) leave-one-tool-out at this threshold
rng = np.random.RandomState(7); bg = D[D.y == 0].group.unique(); rng.shuffle(bg); btest = set(bg[:int(.3 * len(bg))]); loto = {}
for t in ['nmap','unicornscan','hping','zmap','masscan']:
    tr = D[((D.y == 1) & (D.tool != t)) | ((D.y == 0) & ~D.group.isin(btest))]; te = D[((D.y == 1) & (D.tool == t)) | ((D.y == 0) & D.group.isin(btest))]
    pr = mk().fit(tr[F], tr.y).predict_proba(te[F])[:, 1] >= TH
    loto[t] = dict(recall=float(pr[te.y.values == 1].mean()), fpr=float(pr[te.y.values == 0].mean()))
R['loto'] = loto; print('\nleave-one-tool-out:'); print(pd.DataFrame(loto).T.round(3))
final = mk().fit(D[F], D.y)

# 3) lab test
scan_runs = [r for r in lab.run.unique() if r != 'benign_web']
def stream(run, s_): return lab[(lab.run == run) & (lab.src == s_)].sort_values('t').rename(columns={'ackf': 'ack_f'})
labres = {}
for r in scan_runs:
    b = pd.DataFrame(blocks(stream(r, ATT))); pr = final.predict_proba(b[F])[:, 1] >= TH
    labres[r] = dict(blocks=len(b), flagged=int(pr.sum()), first_alert_s=float(b.t_end[pr].min()) if pr.any() else None)
bb = pd.DataFrame(blocks(stream('benign_web', BEN))); fa = int((final.predict_proba(bb[F])[:, 1] >= TH).sum())
R['lab'] = dict(runs=labres, benign_false_alarms=fa, benign_blocks=len(bb))
print(f"\nLAB: runs detected {sum(v['flagged']>0 for v in labres.values())}/{len(labres)}; block recall {sum(v['flagged'] for v in labres.values())/sum(v['blocks'] for v in labres.values()):.3f}; benign false alarms {fa}/{len(bb)}")
print('missed:', [r for r, v in labres.items() if v['flagged'] == 0])

# 4) threshold baselines vs slowdown
def first_alert(ts, ports, k, win, thr):
    t = (ts - ts[0]) * k; j = 0
    for i in range(len(t)):
        while t[i] - t[j] > win: j += 1
        if len(set(ports[j:i + 1])) >= thr: return t[i]
    return None
rules = {'Threshold-fast (15 ports / 10 s)': (10, 15), 'Threshold-slow (15 ports / 120 s)': (120, 15)}
KS = [1, 5, 20, 100]; det = {n: [] for n in rules}; det['GhostScan'] = []
fam = [r for r in scan_runs if r.endswith('delay1s') or r.endswith('delay3s')]    # the slower scan families
def rate(lst): return 100 * sum(x is not None for x in lst) / len(lst)
tab = []
for k in KS:
    row = {'slowdown': k}
    for sel, nm in ((scan_runs, 'all17'), (fam, 'slow8')):
        for n, (w, th) in rules.items():
            row[f'{n}|{nm}'] = rate([first_alert(stream(r, ATT).t.values, stream(r, ATT).dport.values, k, w, th) for r in sel])
        row[f'GhostScan|{nm}'] = rate([(1 if labres[r]['flagged'] > 0 else None) for r in sel])
    gd = [labres[r]['first_alert_s'] * k for r in scan_runs if labres[r]['first_alert_s'] is not None]
    row['GhostScan_median_delay_s'] = float(np.median(gd)); tab.append(row)
T = pd.DataFrame(tab); R['dilation'] = tab
print('\n% of lab scan runs detected vs slowdown (all 17 / the 8 slower runs):')
print(T[['slowdown'] + [c for c in T.columns if '|slow8' in c] + ['GhostScan_median_delay_s']].round(1).to_string(index=False))
R['threshold_benign_alarm'] = {n: first_alert(stream('benign_web', BEN).t.values, stream('benign_web', BEN).dport.values, 1, w, th) is not None for n, (w, th) in rules.items()}

# 5) figures
import os; os.makedirs('figures', exist_ok=True)
fig, ax = plt.subplots(figsize=(6.4, 4))
for n, st in (('Threshold-fast (15 ports / 10 s)', 'o--'), ('Threshold-slow (15 ports / 120 s)', 's--'), ('GhostScan', 'D-')):
    ax.plot(KS, T[f'{n}|slow8'], st, label=n, lw=2.2 if n == 'GhostScan' else 1.5)
ax.set_xscale('log'); ax.set_xticks(KS); ax.set_xticklabels([f'x{k}' for k in KS]); ax.set_ylim(-3, 105)
ax.set_xlabel('Scan slowdown factor (time-dilated nmap scans, 1-3 s base delay)'); ax.set_ylabel('% of scans detected'); ax.grid(alpha=.3); ax.legend(fontsize=8)
ax.set_title('Fig. 1  Detection rate as scans get slower'); fig.tight_layout(); fig.savefig('figures/fig1_slowdown.png', dpi=200)
e1 = json.load(open('results/exp01.json'))['leave_one_tool_out']
tools = ['nmap','unicornscan','hping','zmap','masscan']; w = .38; x = np.arange(len(tools))
fig, ax = plt.subplots(figsize=(6.4, 4))
ax.bar(x - w/2, [100 * e1[t if t != 'unicornscan' else 'unicornscan']['rec'] for t in tools], w, label='Per-packet RF (base paper)')
ax.bar(x + w/2, [100 * loto[t]['recall'] for t in tools], w, label='GhostScan (per-source behaviour)')
ax.set_xticks(x); ax.set_xticklabels(tools); ax.set_ylabel('Recall on UNSEEN scan tool (%)'); ax.set_ylim(0, 105); ax.legend(fontsize=8); ax.grid(axis='y', alpha=.3)
ax.set_title('Fig. 2  Leave-one-tool-out generalization'); fig.tight_layout(); fig.savefig('figures/fig2_leave_one_tool_out.png', dpi=200)
json.dump(R, open('results/final.json', 'w'), indent=1, default=str); print('\nsaved figures + results/final.json')
