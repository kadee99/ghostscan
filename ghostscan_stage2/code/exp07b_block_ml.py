"""Exp 07b: classifier comparison on GhostScan v2 block features (strict probes + retransmission augmentation).
RF, DT, GB, SVM and a stacking ensemble. Threshold per model from grouped CV only (benign FPR <= 5%)."""
from exp05_fixes import *
import json, os
ONLY = os.environ.get('ONLY')
from sklearn.ensemble import HistGradientBoostingClassifier, StackingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
F = ['uniq_dport', 'ent_dport', 'payload', 'probe_strict']
RFm = lambda n=300: RandomForestClassifier(n_estimators=n, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)
HGB = lambda: HistGradientBoostingClassifier(max_depth=4, max_iter=150, random_state=42)
class SubSVM:
    '''RBF-SVM with calibrated probabilities, trained on a 6000-row random subsample (SVM training is O(n^2)).'''
    def fit(self, X, y):
        i = np.random.RandomState(0).choice(len(X), min(6000, len(X)), replace=False)
        self.m = make_pipeline(StandardScaler(), SVC(kernel='rbf', C=1, gamma=0.5, class_weight='balanced', probability=True, random_state=0)).fit(X.iloc[i], y.iloc[i]); return self
    def predict_proba(self, X): return self.m.predict_proba(X)
MODELS = {'RF': lambda: RFm(), 'DT': lambda: DecisionTreeClassifier(max_depth=8, class_weight='balanced', random_state=42), 'GB': HGB,
          'SVM': lambda: SubSVM(),
          'Stacking': lambda: StackingClassifier(estimators=[('rf', RFm(150)), ('gb', HGB()), ('dt', DecisionTreeClassifier(max_depth=8, class_weight='balanced', random_state=42)),
                                                             ('lr', make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight='balanced')))],
                                                 final_estimator=LogisticRegression(max_iter=1000), cv=3, n_jobs=-1)}
def score(mod, X):
    if hasattr(mod, 'predict_proba'): return mod.predict_proba(X)[:, 1]
    return 1 / (1 + np.exp(-mod.decision_function(X)))
out = {}
for name, fac in [(k, v) for k, v in MODELS.items() if not ONLY or k == ONLY]:
    oof = np.zeros(len(D))
    for tr, te in GroupKFold(5).split(D, D.y, D.group):
        trD = D.iloc[tr]; trD = pd.concat([trD, DA[DA.group.isin(set(trD.group))]])
        oof[te] = score(fac().fit(trD[F], trD.y), D.iloc[te][F])
    best = None
    for th in np.arange(0.05, 0.96, 0.01):
        p = oof >= th; fpr = (p & (D.y == 0)).sum() / (D.y == 0).sum(); rec = (p & (D.y == 1)).sum() / (D.y == 1).sum()
        if fpr <= 0.05 and (best is None or rec > best[1]): best = (float(th), float(rec), float(fpr))
    note = ''
    if best is None:                                   # no threshold reaches FPR<=5%: use the strictest one and report the real numbers
        th = 0.95; p_ = oof >= th; best = (th, float((p_ & (D.y == 1)).sum() / (D.y == 1).sum()), float((p_ & (D.y == 0)).sum() / (D.y == 0).sum())); note = 'FPR above 5% at every threshold'
    TH = best[0]; p = oof >= TH
    cv = dict(note=note, th=round(TH, 2), prec=round(precision_score(D.y, p), 3), rec=round(recall_score(D.y, p), 3), f1=round(f1_score(D.y, p), 3), fpr=round(best[2], 3))
    rng2 = np.random.RandomState(7); bg = D[D.y == 0].group.unique(); rng2.shuffle(bg); btest = set(bg[:int(.3 * len(bg))]); loto = {}
    for t in ['nmap', 'unicornscan', 'hping', 'zmap', 'masscan']:
        tr = D[((D.y == 1) & (D.tool != t)) | ((D.y == 0) & ~D.group.isin(btest))]; te = D[((D.y == 1) & (D.tool == t)) | ((D.y == 0) & D.group.isin(btest))]
        tr = pd.concat([tr, DA[DA.tool != t]]); pr = score(fac().fit(tr[F], tr.y), te[F]) >= TH; loto[t] = round(float(pr[te.y.values == 1].mean()), 2)
    fin = fac().fit(pd.concat([D, DA])[F], pd.concat([D, DA]).y)
    d1 = {r: int((score(fin, b[F]) >= TH).sum()) for r, b in LB1.items() if len(b)}; fa1 = int((score(fin, BN1[F]) >= TH).sum())
    d2 = {r: int((score(fin, b[F]) >= TH).sum()) for r, b in LB2.items() if len(b)}; fa2 = int((score(fin, BN2[F]) >= TH).sum())
    out[name] = dict(cv=cv, loto=loto, loto_mean=round(float(np.mean(list(loto.values()))), 3), lab1=f"{sum(v > 0 for v in d1.values())}/{len(runs1)}", lab1_fa=f"{fa1}/{len(BN1)}",
                     lab2=f"{sum(v > 0 for v in d2.values())}/{len(runs2)}", lab2_fa=f"{fa2}/{len(BN2)}")
    print(name, json.dumps(out[name]), flush=True)
json.dump(out, open('results/exp07b_block_ml%s.json' % ('_' + ONLY if ONLY else ''), 'w'), indent=1)
