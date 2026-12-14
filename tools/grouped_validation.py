"""Independent group-aware calibration and evaluation for the existing v2 RF.

The original experiments and archived results are not modified. The caller must
supply original and augmented development blocks; independent lab data is excluded.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

FEATURES = ['uniq_dport', 'ent_dport', 'payload', 'probe_strict']


def rf_factory():
    return RandomForestClassifier(n_estimators=300, max_depth=8, class_weight='balanced', random_state=42, n_jobs=-1)


def require_classes(frame):
    if set(frame.y.unique()) != {0, 1}:
        raise ValueError('both classes required in each training and evaluation partition')


def partitions(frame, folds):
    require_classes(frame)
    if min(frame.groupby('y').group.nunique()) < folds:
        raise ValueError('insufficient distinct source groups per class for requested folds')
    cv = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=42)
    for train, test in cv.split(frame[FEATURES], frame.y, frame.group):
        a, b = frame.iloc[train], frame.iloc[test]
        require_classes(a)
        require_classes(b)
        if set(a.group) & set(b.group):
            raise ValueError('source leakage in grouped partition')
        yield train, test


def fit_training(train, augmented, factory):
    require_classes(train)
    # Require the exact original (source, tool) pair, not just a matching source.
    pairs = train[['group', 'tool']].drop_duplicates()
    aug = augmented.merge(pairs, on=['group', 'tool'], how='inner')
    fit = pd.concat([train, aug], ignore_index=True)
    return factory().fit(fit[FEATURES], fit.y)


def metrics(y, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    if tn + fp == 0 or tp + fn == 0:
        raise ValueError('both classes required for metrics')
    return dict(tp=int(tp), tn=int(tn), fp=int(fp), fn=int(fn),
                precision=float(precision_score(y, pred, zero_division=0)),
                recall=float(recall_score(y, pred, zero_division=0)),
                f1=float(f1_score(y, pred, zero_division=0)), fpr=float(fp / (fp + tn)))


def select_threshold(y, score, cap=.05):
    # Match the historical grid, with an explicit no-positive fallback.
    if not 0 <= cap <= 1:
        raise ValueError('invalid FPR cap')
    y, score = np.asarray(y), np.asarray(score)
    if set(y) != {0, 1} or y.shape != score.shape or not np.all(np.isfinite(score)) or np.any((score < 0) | (score > 1)):
        raise ValueError('invalid calibration labels or probabilities')
    candidates = []
    for th in np.arange(5, 96) / 100:
        m = metrics(y, score >= th)
        if m['fpr'] <= cap:
            candidates.append((m['recall'], -m['fpr'], float(th)))
    if not candidates:
        return float(np.nextafter(1., 2.)), False
    return max(candidates)[2], True


def calibrate(train, augmented, factory=rf_factory, folds=5):
    oof = np.full(len(train), np.nan)
    for tr, va in partitions(train, folds):
        model = fit_training(train.iloc[tr], augmented, factory)
        oof[va] = model.predict_proba(train.iloc[va][FEATURES])[:, 1]
    threshold, feasible = select_threshold(train.y.to_numpy(), oof)
    return threshold, feasible


def evaluate_partition(train, test, augmented, factory=rf_factory, folds=5):
    if set(train.group) & set(test.group):
        raise ValueError('source leakage between outer train and test')
    require_classes(test)
    threshold, feasible = calibrate(train, augmented, factory, folds)
    model = fit_training(train, augmented, factory)
    prob = model.predict_proba(test[FEATURES])[:, 1]
    return dict(threshold=threshold, calibration_grid_feasible=feasible,
                roc_auc=float(roc_auc_score(test.y, prob)), **metrics(test.y, prob >= threshold))


def grouped_outer(frame, augmented, factory=rf_factory, outer=5, inner=4):
    return [evaluate_partition(frame.iloc[tr], frame.iloc[te], augmented, factory, inner)
            for tr, te in partitions(frame, outer)]


def leave_tool_out(frame, augmented, tool, benign_test_groups, factory=rf_factory, inner=4):
    test = frame[((frame.y == 1) & (frame.tool == tool)) |
                 ((frame.y == 0) & frame.group.isin(benign_test_groups))]
    train = frame[~frame.group.isin(set(test.group)) & ~((frame.y == 1) & (frame.tool == tool))]
    # No held-out tool may contribute to model training or threshold calibration.
    aug = augmented[augmented.tool != tool]
    return evaluate_partition(train, test, aug, factory, inner)
