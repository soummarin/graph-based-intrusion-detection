"""Metrics for imbalanced intrusion detection."""
from __future__ import annotations

import numpy as np
from sklearn import metrics as M


def _nan_auc(fn, y, s):
    return float(fn(y, s)) if 0 < y.sum() < len(y) else None


def expected_calibration_error(y, p, bins: int = 15) -> float:
    idx = np.clip((p * bins).astype(int), 0, bins - 1)
    return float(sum(abs(p[idx == b].mean() - y[idx == b].mean()) * (idx == b).mean() for b in range(bins) if (idx == b).any()))


def binary_metrics(y: np.ndarray, score: np.ndarray, threshold: float = 0.5) -> dict:
    y, pred = y.astype(int), (score >= threshold).astype(int)
    tn, fp, fn, tp = M.confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "n": len(y), "positives": int(y.sum()), "threshold": float(threshold),
        "accuracy": float((tp + tn) / max(len(y), 1)),
        "precision": float(tp / max(tp + fp, 1)), "recall": float(tp / max(tp + fn, 1)),
        "macro_f1": float(M.f1_score(y, pred, labels=[0, 1], average="macro", zero_division=0)),
        "weighted_f1": float(M.f1_score(y, pred, average="weighted", zero_division=0)),
        "roc_auc": _nan_auc(M.roc_auc_score, y, score), "pr_auc": _nan_auc(M.average_precision_score, y, score),
        "fpr": float(fp / max(fp + tn, 1)), "fnr": float(fn / max(fn + tp, 1)),
        "brier": float(np.mean((score - y) ** 2)), "ece": expected_calibration_error(y, score),
        "confusion": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def recall_at_fpr(y, score, fpr: float = 0.001) -> float | None:
    if not 0 < y.sum() < len(y):
        return None
    f, t, _ = M.roc_curve(y, score)
    return float(t[f <= fpr].max())


def family_recall(family, y, score, threshold) -> dict:
    pred = score >= threshold
    return {f: {"flows": int((family == f).sum()), "recall": float(pred[family == f].mean())}
            for f in np.unique(family[y == 1])}


def best_threshold(y: np.ndarray, score: np.ndarray) -> float:
    """Threshold with the best F1 on *validation* data. Falls back to 0.5 without positives."""
    if not 0 < y.sum() < len(y):
        return 0.5
    p, r, t = M.precision_recall_curve(y, score)
    f1 = 2 * p * r / np.clip(p + r, 1e-12, None)
    i = int(np.argmax(f1[:-1]))
    # midpoint between neighbouring scores: less brittle than sitting exactly on one flow
    lower = score[score < t[i]]
    return float((t[i] + lower.max()) / 2) if len(lower) else float(t[i])


def multiclass_metrics(y: np.ndarray, proba: np.ndarray, classes: list[str]) -> dict:
    pred, labels = proba.argmax(1), np.arange(len(classes))
    p, r, f, s = M.precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
    present = s > 0
    ap = [_nan_auc(M.average_precision_score, (y == k).astype(int), proba[:, k]) for k in labels]
    return {
        "n": len(y), "accuracy": float((pred == y).mean()), "macro_f1": float(f[present].mean()),
        "weighted_f1": float(np.average(f, weights=s)),
        "pr_auc": float(np.mean([a for a in ap if a is not None])),
        "per_class": {c: {"precision": float(p[k]), "recall": float(r[k]), "f1": float(f[k]), "support": int(s[k]),
                          "pr_auc": ap[k]} for k, c in enumerate(classes)},
        "confusion": M.confusion_matrix(y, pred, labels=labels).tolist(), "classes": classes,
    }
