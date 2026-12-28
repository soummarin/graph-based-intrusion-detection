"""Fitted preprocessing. ``fit`` must only ever be called with training rows."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from .schema import CATEGORICAL

_CATEGORIES = {"protocol": [0, 6, 17], "port_class": [0, 1, 2]}


class Preprocessor:
    """Median imputation -> signed log1p -> standardise -> one-hot. Serialised as plain JSON."""

    def __init__(self, corr_threshold: float = 0.98, clip: float = 8.0):
        self.corr_threshold, self.clip = corr_threshold, clip
        self.dropped: dict[str, str] = {}

    @staticmethod
    def _log(x):
        return np.sign(x) * np.log1p(np.abs(x))

    def fit(self, df: pd.DataFrame, columns: list[str]) -> "Preprocessor":
        x = df[columns].astype("float64")
        self.dropped = {c: "constant in training data" for c in columns if x[c].nunique(dropna=True) <= 1}
        keep = [c for c in columns if c not in self.dropped]
        self.median_ = x[keep].median().fillna(0.0)
        z = self._log(x[keep].fillna(self.median_))
        corr = z.sample(min(len(z), 50_000), random_state=0).corr().abs().to_numpy()
        kept: list[int] = []
        for i, col in enumerate(keep):  # first column of each correlated group survives
            twin = next((j for j in kept if corr[i, j] > self.corr_threshold), None)
            if twin is None:
                kept.append(i)
            else:
                self.dropped[col] = f"|r|={corr[i, twin]:.3f} with {keep[twin]}"
        self.columns = [keep[i] for i in kept]
        self.median_ = self.median_[self.columns]
        self.mean_, self.std_ = z[self.columns].mean(), z[self.columns].std().replace(0, 1.0)
        self.n_fit_rows = len(df)
        return self

    @property
    def feature_names(self) -> list[str]:
        return self.columns + [f"{c}={v}" for c in CATEGORICAL for v in _CATEGORIES[c]]

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        missing = [c for c in self.columns if c not in df]
        if missing:
            raise ValueError(f"Missing model features: {missing[:5]}")
        z = self._log(df[self.columns].astype("float64").fillna(self.median_))
        z = ((z - self.mean_) / self.std_).clip(-self.clip, self.clip).to_numpy("float32")
        cats = [(df[c].to_numpy() == v).astype("float32")[:, None] for c in CATEGORICAL for v in _CATEGORIES[c]]
        return np.hstack([z, *cats])

    def to_dict(self) -> dict:
        return {"corr_threshold": self.corr_threshold, "clip": self.clip, "columns": self.columns,
                "dropped": self.dropped, "n_fit_rows": self.n_fit_rows,
                **{k: [float(v) for v in getattr(self, k + "_")] for k in ("median", "mean", "std")}}

    @classmethod
    def from_dict(cls, d: dict) -> "Preprocessor":
        p = cls(d["corr_threshold"], d["clip"])
        p.columns, p.dropped, p.n_fit_rows = d["columns"], d["dropped"], d["n_fit_rows"]
        for k in ("median", "mean", "std"):
            setattr(p, k + "_", pd.Series(d[k], index=p.columns))
        return p

    def save(self, path: Path):
        Path(path).write_text(json.dumps(self.to_dict(), indent=1))

    @classmethod
    def load(cls, path: Path):
        return cls.from_dict(json.loads(Path(path).read_text()))
