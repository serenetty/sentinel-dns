"""Unsupervised behavioral model over per-client window features.

It is trained on benign traffic only and learns what "normal" looks like. Two algorithms:
- `iforest`: Isolation Forest, a strong and cheap baseline.
- `autoencoder`: the project's custom model. A bottlenecked MLP is trained to reconstruct
  its input; windows it reconstructs badly are anomalous.

Both produce a score where higher means more anomalous. The alert threshold is a high
percentile of the scores on the benign training data, so the expected false-positive
rate is set explicitly (e.g. 99.5 → about 0.5 % of benign windows).
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from sentinel.features.window import WINDOW_FEATURE_NAMES
from sentinel.models.registry import ModelBundle, new_version

NAME = "window_anomaly"

# Heavy-tailed counts are log-scaled before standardization
_LOG_COLS = {
    "query_count",
    "query_rate",
    "unique_qnames",
    "unique_registered",
    "max_subdomains_per_registered",
    "max_qname_len",
    "iat_mean",
}
_LOG_IDX = [i for i, n in enumerate(WINDOW_FEATURE_NAMES) if n in _LOG_COLS]


def _log_some(x: np.ndarray) -> np.ndarray:
    x = np.array(x, dtype=float, copy=True)
    x[:, _LOG_IDX] = np.log1p(np.clip(x[:, _LOG_IDX], 0, None))
    return x


@dataclass
class AutoencoderScorer:
    """Pipeline(preprocess) + MLP reconstructing its own input; score = mean squared error."""

    pre: Pipeline
    mlp: MLPRegressor

    def score(self, x: np.ndarray) -> np.ndarray:
        z = self.pre.transform(x)
        return np.mean((self.mlp.predict(z) - z) ** 2, axis=1)


@dataclass
class IForestScorer:
    pipe: Pipeline

    def score(self, x: np.ndarray) -> np.ndarray:
        # score_samples: higher = more normal, so negate
        return -self.pipe.score_samples(x)


def _preprocessor() -> Pipeline:
    return Pipeline([("log", FunctionTransformer(_log_some)), ("scale", StandardScaler())])


def to_matrix(df: pd.DataFrame) -> np.ndarray:
    return df.loc[:, list(WINDOW_FEATURE_NAMES)].to_numpy(dtype=float)


def train(
    benign: pd.DataFrame, algo: str = "iforest", percentile: float = 99.5, seed: int = 42
) -> ModelBundle:
    if len(benign) < 50:
        raise ValueError(f"Need at least 50 benign windows to train, got {len(benign)}")
    x = to_matrix(benign)

    if algo == "iforest":
        pipe = Pipeline(
            [
                ("pre", _preprocessor()),
                (
                    "iforest",
                    IsolationForest(n_estimators=300, contamination="auto", random_state=seed),
                ),
            ]
        )
        pipe.fit(x)
        scorer = IForestScorer(pipe)
    elif algo == "autoencoder":
        pre = _preprocessor().fit(x)
        z = pre.transform(x)
        mlp = MLPRegressor(
            hidden_layer_sizes=(12, 4, 12),
            activation="tanh",
            alpha=1e-3,
            max_iter=2000,
            early_stopping=True,
            random_state=seed,
        )
        mlp.fit(z, z)
        scorer = AutoencoderScorer(pre, mlp)
    else:
        raise ValueError(f"unknown algo {algo!r}")

    scores = scorer.score(x)
    threshold = float(np.percentile(scores, percentile))
    return ModelBundle(
        name=NAME,
        version=new_version(),
        estimator=scorer,
        feature_names=WINDOW_FEATURE_NAMES,
        threshold=threshold,
        params={"algo": algo, "percentile": percentile, "n_train": len(benign), "seed": seed},
        metrics={"train_score_p50": float(np.median(scores)), "threshold": threshold},
    )


def evaluate(bundle: ModelBundle, df: pd.DataFrame, label_col: str = "label") -> dict[str, float]:
    """Precision/recall on a labeled window set (label 1 = attack window)."""
    from sklearn.metrics import precision_recall_fscore_support, roc_auc_score

    scores = bundle.estimator.score(to_matrix(df))
    pred = scores >= bundle.threshold
    y = df[label_col].to_numpy(dtype=int)
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    out = {"precision": float(p), "recall": float(r), "f1": float(f), "n": int(len(df))}
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, scores))
    return out
