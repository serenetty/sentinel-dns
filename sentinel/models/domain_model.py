"""Supervised per-query classifier: does this name look machine-generated or encoded?

It is trained on labeled names:
- label 0: popular benign names (e.g. the Tranco top list) plus benign lab traffic
- label 1: algorithmically generated domains from public DGA feeds, plus suspicious names
  recorded during lab attack runs

The threshold is chosen on a validation split to reach a target precision, because
false positives are what wear out an analyst.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import train_test_split

from sentinel.features.domain import FEATURE_NAMES, domain_features
from sentinel.models.registry import ModelBundle, new_version

NAME = "domain_classifier"


def featurize(qnames: pd.Series, registered: pd.Series | None = None) -> np.ndarray:
    regs = registered if registered is not None else pd.Series([None] * len(qnames))
    rows = [
        [domain_features(q, r if isinstance(r, str) and r else None)[f] for f in FEATURE_NAMES]
        for q, r in zip(qnames, regs, strict=True)
    ]
    return np.asarray(rows, dtype=float)


def _threshold_for_precision(y: np.ndarray, p: np.ndarray, target: float) -> float:
    prec, _rec, thr = precision_recall_curve(y, p)
    # prec has one more element than thr; pick the lowest threshold reaching the target
    ok = np.where(prec[:-1] >= target)[0]
    return float(thr[ok[0]]) if len(ok) else 0.5


def train(df: pd.DataFrame, target_precision: float = 0.98, seed: int = 42) -> ModelBundle:
    """df columns: qname, label (0/1), optional registered_domain."""
    df = df.dropna(subset=["qname", "label"]).drop_duplicates(subset=["qname"])
    y = df["label"].astype(int).to_numpy()
    if len(np.unique(y)) != 2:
        raise ValueError("Training data needs both benign (0) and malicious (1) examples")
    x = featurize(df["qname"], df.get("registered_domain"))

    x_tr, x_te, y_tr, y_te = train_test_split(x, y, test_size=0.25, stratify=y, random_state=seed)
    x_fit, x_val, y_fit, y_val = train_test_split(
        x_tr, y_tr, test_size=0.2, stratify=y_tr, random_state=seed
    )
    clf = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, random_state=seed)
    clf.fit(x_fit, y_fit)
    threshold = _threshold_for_precision(y_val, clf.predict_proba(x_val)[:, 1], target_precision)

    # Refit on train+val, then report on the untouched test split
    clf.fit(x_tr, y_tr)
    p_te = clf.predict_proba(x_te)[:, 1]
    pred = p_te >= threshold
    tp = int((pred & (y_te == 1)).sum())
    metrics = {
        "roc_auc": float(roc_auc_score(y_te, p_te)),
        "avg_precision": float(average_precision_score(y_te, p_te)),
        "precision": tp / max(int(pred.sum()), 1),
        "recall": tp / max(int((y_te == 1).sum()), 1),
        "n_train": int(len(y_tr)),
        "n_test": int(len(y_te)),
        "threshold": threshold,
    }
    return ModelBundle(
        name=NAME,
        version=new_version(),
        estimator=clf,
        feature_names=FEATURE_NAMES,
        threshold=threshold,
        params={"target_precision": target_precision, "seed": seed},
        metrics=metrics,
    )


def score(bundle: ModelBundle, qnames: list[str], registered: list[str | None]) -> np.ndarray:
    x = featurize(pd.Series(qnames), pd.Series(registered))
    return bundle.estimator.predict_proba(x)[:, 1]
