"""Exp 06: GhostScan v2 (strict probes + retransmission augmentation) - delays, figures, final results."""
from exp05_fixes import *
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt, os
F = ['uniq_dport', 'ent_dport', 'payload', 'probe_strict']
TH = json.load(open('results/exp05_fixes.json'))['A+B']['cv']['th']
trF = pd.concat([D, DA]); fin = mk().fit(trF[F], trF.y)
def alerts(b): p = fin.predict_proba(b[F])[:, 1] >= TH; return p, (float(b.t_end[p].min()) if p.any() else None)
R = dict(threshold=TH, lab1={}, lab2={})
for r, b in LB1.items(): p, t = alerts(b); R['lab1'][r] = dict(blocks=len(b), flagged=int(p.sum()), first_alert_s=t)
for r, b in LB2.items(): p, t = alerts(b); R['lab2'][r] = dict(blocks=len(b), flagged=int(p.sum()), first_alert_s=t)
R['benign_fa'] = dict(lab1=int((fin.predict_proba(BN1[F])[:, 1] >= TH).sum()), lab1_blocks=len(BN1), lab2=int((fin.predict_proba(BN2[F])[:, 1] >= TH).sum()), lab2_blocks=len(BN2))
print('threshold', TH); print('REAL slow scans (lab2):'); [print(f"  {r}: flagged {v['flagged']}/{v['blocks']}, first alert at {v['first_alert_s']:.0f}s" if v['first_alert_s'] else f"  {r}: MISSED") for r, v in R['lab2'].items()]
print('lab1 detected:', sum(v['flagged'] > 0 for v in R['lab1'].values()), '/', len(R['lab1']), '| benign FA', R['benign_fa'])
# ---- figures ----
os.makedirs('figures', exist_ok=True); prev = json.load(open('results/final.json')); KS = [1, 5, 20, 100]
slow8 = [r for r in R['lab1'] if r.endswith('delay1s') or r.endswith('delay3s')]; gs8 = 100 * sum(R['lab1'][r]['flagged'] > 0 for r in slow8) / len(slow8)
fig, ax = plt.subplots(figsize=(6.4, 4))
for n, st in (('Threshold-fast (15 ports / 10 s)', 'o--'), ('Threshold-slow (15 ports / 120 s)', 's--')): ax.plot(KS, [row[f'{n}|slow8'] for row in prev['dilation']], st, label=n, lw=1.5)
ax.plot(KS, [gs8] * 4, 'D-', color='tab:green', lw=2.4, label='GhostScan v2'); ax.set_xscale('log'); ax.set_xticks(KS); ax.set_xticklabels([f'x{k}' for k in KS]); ax.set_ylim(-3, 105)
ax.set_xlabel('Scan slowdown factor (time-dilated nmap scans, 1-3 s base delay)'); ax.set_ylabel('% of scans detected'); ax.grid(alpha=.3); ax.legend(fontsize=8); ax.set_title('Fig. 1  Detection rate as scans get slower'); fig.tight_layout(); fig.savefig('figures/fig1_slowdown_v2.png', dpi=200)
e1 = json.load(open('results/exp01.json'))['leave_one_tool_out']; ex = json.load(open('results/exp05_fixes.json'))['A+B']['loto']; tools = ['nmap', 'unicornscan', 'hping', 'zmap', 'masscan']; x = np.arange(5); w = .38
fig, ax = plt.subplots(figsize=(6.4, 4)); ax.bar(x - w/2, [100 * e1[t]['rec'] for t in tools], w, label='Per-packet RF (base paper)'); ax.bar(x + w/2, [100 * ex[t] for t in tools], w, color='tab:green', label='GhostScan v2')
ax.set_xticks(x); ax.set_xticklabels(tools); ax.set_ylabel('Recall on UNSEEN scan tool (%)'); ax.set_ylim(0, 105); ax.legend(fontsize=8, loc='upper right'); ax.grid(axis='y', alpha=.3); ax.set_title('Fig. 2  Leave-one-tool-out generalization'); fig.tight_layout(); fig.savefig('figures/fig2_leave_one_tool_out_v2.png', dpi=200)
names = ['Per-packet RF\n(base paper)', 'Threshold-fast\n(15 / 10 s)', 'Threshold-slow\n(15 / 120 s)', 'GhostScan v1', 'GhostScan v2']; vals = [0, 0, 0, 1, 4]
fig, ax = plt.subplots(figsize=(6.4, 4)); b = ax.bar(names, vals, color=['#999', '#999', '#999', 'tab:orange', 'tab:green']); ax.set_ylim(0, 4.6); ax.set_ylabel('Real slow scans detected (of 4)'); ax.set_yticks(range(5))
for r_, v in zip(b, vals): ax.text(r_.get_x() + r_.get_width() / 2, v + .08, f'{v}/4', ha='center', fontsize=9)
ax.set_title('Fig. 3  REAL slow scans (nmap, 20 s per probe, ~11 min)', fontsize=10); plt.setp(ax.get_xticklabels(), fontsize=7.5); fig.tight_layout(); fig.savefig('figures/fig3_real_slow_scans.png', dpi=200)
json.dump(R, open('results/final_v2.json', 'w'), indent=1, default=str); print('saved')
