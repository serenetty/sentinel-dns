"""Versioned model artifacts on disk (models/) plus metadata in Postgres (model_runs)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib

from sentinel.config import get_settings


@dataclass
class ModelBundle:
    """Everything needed to score: the fitted estimator, its feature order and threshold."""

    name: str
    version: str
    estimator: Any
    feature_names: tuple[str, ...]
    threshold: float
    params: dict[str, Any]
    metrics: dict[str, Any]


def new_version() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def artifact_path(name: str, version: str, models_dir: Path | None = None) -> Path:
    d = models_dir or get_settings().models_dir
    return d / f"{name}-{version}.joblib"


def save(
    bundle: ModelBundle, conn=None, activate: bool = True, models_dir: Path | None = None
) -> Path:
    path = artifact_path(bundle.name, bundle.version, models_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)
    if conn is not None:
        with conn.transaction():
            if activate:
                conn.execute(
                    "UPDATE model_runs SET active = false WHERE model_name = %s", (bundle.name,)
                )
            conn.execute(
                """INSERT INTO model_runs (model_name, version, artifact, params, metrics, active)
                   VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s)""",
                (
                    bundle.name,
                    bundle.version,
                    str(path),
                    json.dumps(bundle.params, default=str),
                    json.dumps(bundle.metrics, default=str),
                    activate,
                ),
            )
    return path


def load_active(name: str, conn=None, models_dir: Path | None = None) -> ModelBundle | None:
    """Active version from Postgres if available, else the newest artifact on disk."""
    if conn is not None:
        row = conn.execute(
            "SELECT artifact FROM model_runs WHERE model_name = %s AND active", (name,)
        ).fetchone()
        if row and Path(row["artifact"]).exists():
            return joblib.load(row["artifact"])
    d = models_dir or get_settings().models_dir
    candidates = sorted(d.glob(f"{name}-*.joblib"))
    return joblib.load(candidates[-1]) if candidates else None
