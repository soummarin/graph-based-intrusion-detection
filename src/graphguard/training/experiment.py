"""One experiment = one (model, protocol, seed, task). Identical rows are scored for every model."""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

from ..data import ingest, splits
from ..data.preprocess import Preprocessor
from ..evaluation import metrics as M
from ..graph.builder import build_graph
from ..models.bundle import KINDS, Bundle
from . import train as T


class Context:
    """Everything shared by the models of one (protocol, seed): split, scaler, graph."""

    def __init__(self, df: pd.DataFrame, protocol: str, seed: int, cfg: dict, graph=None):
        self.df, self.protocol, self.seed, self.cfg = df, protocol, seed, cfg
        self.split = splits.make_split(df, protocol, seed, cfg["fractions"], cfg["purge_windows"])
        self.mask = splits.evaluation_mask(self.split, df["dup_group"].to_numpy())
        self.summary = splits.check_split(df, self.split, self.mask, protocol)
        self.tr, self.va, self.te = (self.split == k for k in (splits.TRAIN, splits.VAL, splits.TEST))
        self.va_s, self.te_s = self.va & self.mask, self.te & self.mask
        self.pre = Preprocessor().fit(df[self.tr], ingest.feature_columns(df))
        self.x = self.pre.transform(df)
        self.graph = graph or build_graph(df)
        self.y, self.fam = df["y"].to_numpy("int64"), df["family"].to_numpy(object)

    def context_x(self):
        return np.hstack([self.x, self.graph.context])


def attacker_rule(ctx: Context) -> np.ndarray:
    """Shortcut control: flag a flow if its source was mostly malicious in training."""
    tr = ctx.df.loc[ctx.tr, ["source_ip", "y"]].groupby("source_ip", observed=True)["y"].mean()
    bad = set(tr[tr > 0.5].index)
    return ctx.df["source_ip"].isin(bad).to_numpy().astype(float)


def run(ctx: Context, kind: str, task: str = "binary", overrides: dict | None = None) -> tuple[dict, Bundle | None, np.ndarray]:
    cfg, seed = ctx.cfg, ctx.seed
    if task == "multiclass":
        classes = [c for c in ["Benign", "DoS/DDoS", "Port Scan", "Web Attack", "Brute Force", "Botnet", "Infiltration", "Heartbleed"]
                   if c in set(ctx.fam[ctx.tr])]
        y = pd.Series(ctx.fam).map({c: i for i, c in enumerate(classes)}).fillna(-1).to_numpy("int64")
    else:
        classes, y = ["Benign", "Malicious"], ctx.y
    base = {"model": kind, "protocol": ctx.protocol, "seed": seed, "task": task, "split": ctx.summary}

    if kind == "attacker_ip_rule":
        s = attacker_rule(ctx)
        return {**base, **_score(ctx, s, 0.5), "train_seconds": 0.0, "history": {}}, None, s

    family, uses_ctx = KINDS[kind]
    out_dim = 1 if task == "binary" else len(classes)
    x = ctx.context_x() if uses_ctx else ctx.x
    key = {"xgboost_graph": "xgboost", "mlp_graph": "mlp", "gcn": "gnn", "sage": "gnn", "gat": "gnn"}.get(kind, kind)
    c = {**cfg[key], **(overrides or {})}
    t0 = time.perf_counter()
    if family == "sklearn":
        model, hist = T.fit_sklearn(kind, x[ctx.tr], y[ctx.tr], c, seed, len(classes))
    elif family == "xgboost":
        model, hist = T.fit_xgboost(x[ctx.tr], y[ctx.tr], x[ctx.va_s], y[ctx.va_s], c, seed, len(classes))
    elif family == "mlp":
        model, hist = T.fit_mlp(x[ctx.tr], y[ctx.tr], x[ctx.va_s], y[ctx.va_s], c, seed, out_dim)
    else:
        model, hist = T.fit_gnn(kind, ctx.graph, ctx.x, y, ctx.tr, ctx.va, ctx.va_s, c, seed, out_dim)
    seconds = time.perf_counter() - t0

    bundle = Bundle(kind, model, ctx.pre, {"task": task, "classes": classes})
    proba = bundle.raw(ctx.df, ctx.graph, ctx.x)
    score = 1 - proba[:, 0]
    bundle.meta["threshold"] = M.best_threshold(ctx.y[ctx.va_s], score[ctx.va_s])
    bundle.meta["calibration"] = _platt(ctx.y[ctx.va_s], score[ctx.va_s])
    res = {**base, **_score(ctx, score, bundle.meta["threshold"]), "train_seconds": seconds, "history": hist, "params": c}
    cal = bundle.calibrate(score[ctx.te_s])
    res["calibrated"] = {"brier": float(np.mean((cal - ctx.y[ctx.te_s]) ** 2)), "ece": M.expected_calibration_error(ctx.y[ctx.te_s], cal)}
    if task == "multiclass":
        ok = ctx.te_s & (y >= 0)
        res["multiclass"] = M.multiclass_metrics(y[ok], proba[ok], classes)
    return res, bundle, score


def _platt(y, s):
    if not 0 < y.sum() < len(y):
        return None
    s = np.clip(s, 1e-7, 1 - 1e-7)
    lr = LogisticRegression().fit(np.log(s / (1 - s))[:, None], y)
    return {"method": "platt", "a": float(lr.coef_[0, 0]), "b": float(lr.intercept_[0])}


def _score(ctx: Context, s: np.ndarray, thr: float) -> dict:
    y, k, a = ctx.y, ctx.te_s, ctx.te
    return {
        "test": {**M.binary_metrics(y[k], s[k], thr), "recall_at_fpr_0.1%": M.recall_at_fpr(y[k], s[k])},
        "test_all_flows": M.binary_metrics(y[a], s[a], thr),   # includes near-duplicates of training flows
        "val": M.binary_metrics(y[ctx.va_s], s[ctx.va_s], thr),
        "family_recall": M.family_recall(ctx.fam[k], y[k], s[k], thr),
    }


def latency(bundle: Bundle, df: pd.DataFrame, repeats: int = 5) -> dict:
    """End-to-end time (features + graph + model) for one realistic one-minute window."""
    w = df.groupby("window").size()
    part = df[df["window"] == (w - 1000).abs().idxmin()]
    times = []
    for _ in range(repeats + 1):
        t0 = time.perf_counter()
        bundle.raw(part)
        times.append(time.perf_counter() - t0)
    ms = float(np.median(times[1:]) * 1000)
    return {"window_flows": len(part), "ms_per_window": ms, "us_per_flow": ms * 1000 / len(part)}
