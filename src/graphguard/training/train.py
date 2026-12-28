"""Training loops. Every function receives index arrays, so test rows can never reach ``fit``."""
from __future__ import annotations

import copy
import inspect

import numpy as np
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from torch import nn

from .. import config
from ..models.bundle import gnn_logits, mlp_logits, relabel, window_batches
from ..models.gnn import MLP, EdgeGNN


_LR_PARAMS = inspect.signature(LogisticRegression).parameters   # scikit-learn 1.10 renamed C to alpha = 1/C


def class_weights(y: np.ndarray, classes: int) -> np.ndarray:
    """Square-root inverse frequency, normalised to mean 1 over samples (multiclass only)."""
    n = np.bincount(y, minlength=classes)
    w = np.where(n > 0, np.sqrt(n.sum() / np.maximum(n, 1)), 0)
    return w / (w[y].mean())


def fit_sklearn(kind, x, y, cfg, seed, classes=2):
    if kind == "logreg":
        model = LogisticRegression(**({"alpha": 1 / cfg["C"]} if "alpha" in _LR_PARAMS else {"C": cfg["C"]}), max_iter=cfg["max_iter"], class_weight=None if classes == 2 else "balanced")
    else:
        model = RandomForestClassifier(**cfg, n_jobs=-1, random_state=seed, class_weight=None if classes == 2 else "balanced_subsample")
    return model.fit(x, y), {}


def fit_xgboost(x, y, xv, yv, cfg, seed, classes=2):
    from xgboost import XGBClassifier

    cfg = dict(cfg)
    extra = {"eval_metric": "logloss"} if classes == 2 else {"eval_metric": "mlogloss", "objective": "multi:softprob"}
    model = XGBClassifier(**cfg, **extra, tree_method="hist", n_jobs=-1, random_state=seed)
    sw = None if classes == 2 else class_weights(y, classes)[y]
    model.fit(x, y, sample_weight=sw, eval_set=[(xv, yv)], verbose=False)
    hist = next(iter(model.evals_result()["validation_0"].values()))
    return model, {"val": [float(v) for v in hist], "best_iteration": int(model.best_iteration)}


def _loss_fn(y, classes, dev):
    if classes == 1:
        bce = nn.BCEWithLogitsLoss()
        return lambda out, t: bce(out[:, 0], t.float())
    return nn.CrossEntropyLoss(weight=torch.tensor(class_weights(y, classes), dtype=torch.float32, device=dev))


def _val_score(logits, y, classes):
    """Early-stopping score (higher is better).

    Binary: negative log-loss, the same criterion XGBoost uses. PR-AUC was tried first but reaches 0.999+
    within a few steps, which stopped the strongest baselines long before they had converged.
    Multiclass: macro F1, so that rare classes count.
    """
    if classes == 1:
        z = logits[:, 0].astype("float64")
        return -float(np.mean(np.logaddexp(0, z) - y * z))
    present = np.unique(y)
    return float(f1_score(y, logits.argmax(1), labels=present, average="macro", zero_division=0))


def _loop(model, cfg, epoch_fn, val_fn, checkpoint=None):
    """Shared loop: AdamW, plateau scheduler, early stopping, best-weights restore."""
    opt = torch.optim.AdamW(model.parameters(), lr=cfg["lr"], weight_decay=cfg["weight_decay"])
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, mode="max", factor=0.5, patience=1)
    best, state, wait, hist = -np.inf, None, 0, {"train_loss": [], "val": [], "lr": []}
    for _ in range(cfg["epochs"]):
        model.train()
        hist["train_loss"].append(epoch_fn(opt))
        score = val_fn()
        hist["val"].append(score)
        hist["lr"].append(opt.param_groups[0]["lr"])
        sched.step(score)
        if score > best + 1e-5:
            best, wait, state = score, 0, copy.deepcopy(model.state_dict())
            if checkpoint:
                torch.save(state, checkpoint)
        else:
            wait += 1
            if wait >= cfg["patience"]:
                break
    model.load_state_dict(state)
    model.eval()
    hist["best_epoch"] = int(np.argmax(hist["val"]))
    return model.cpu(), hist


def fit_mlp(x, y, xv, yv, cfg, seed, classes=1, checkpoint=None):
    config.seed_everything(seed)
    dev = config.device()
    model = MLP(x.shape[1], classes, cfg["hidden"], cfg["dropout"]).to(dev)
    loss_fn = _loss_fn(y, classes, dev)
    tx, ty = torch.from_numpy(x), torch.from_numpy(y.astype("int64"))

    def epoch(opt):
        total = 0.0
        for idx in torch.randperm(len(tx)).split(cfg["batch_size"]):
            opt.zero_grad()
            loss = loss_fn(model(tx[idx].to(dev)), ty[idx].to(dev))
            loss.backward()
            opt.step()
            total += float(loss.detach()) * len(idx)
        return total / len(tx)

    return _loop(model, cfg, epoch, lambda: _val_score(mlp_logits(model, xv), yv, classes), checkpoint)


def fit_gnn(kind, graph, x_edge, y, train_rows, val_rows, val_scored, cfg, seed, classes=1, checkpoint=None):
    """Inductive training: only windows owned by the training partition are ever loaded here.

    ``train_rows``/``val_rows`` are boolean masks. Because splits assign complete windows, a training
    window contains no validation or test flow, so neither features nor labels can leak via messages.
    """
    config.seed_everything(seed)
    dev = config.device()
    tw, vw = np.unique(graph.edge_window[train_rows]), np.unique(graph.edge_window[val_rows])
    assert not np.isin(tw, vw).any() and not np.isin(graph.edge_window[~train_rows], tw).any(), "window leakage"
    model = EdgeGNN(kind, graph.x.shape[1], x_edge.shape[1], classes, cfg["hidden"], cfg["layers"], cfg["heads"],
                    cfg["dropout"], cfg["fanout"] if kind == "sage" else None).to(dev)
    loss_fn = _loss_fn(y[train_rows], classes, dev)
    rng, cap = np.random.default_rng(seed), cfg["max_edges_per_window"]

    def epoch(opt):
        total = count = 0
        for nodes, edges in window_batches(graph, rng.permutation(tw), cfg["windows_per_batch"]):
            edges = [e if len(e) <= cap else rng.choice(e, cap, replace=False) for e in edges]
            n, e = np.sort(np.concatenate(nodes)), np.concatenate(edges)
            opt.zero_grad()
            out = model(torch.from_numpy(graph.x[n]).to(dev), relabel(graph, n, e).to(dev), torch.from_numpy(x_edge[e]).to(dev))
            loss = loss_fn(out, torch.from_numpy(y[e].astype("int64")).to(dev))
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
            total, count = total + float(loss.detach()) * len(e), count + len(e)
        return total / count

    def validate():
        return _val_score(gnn_logits(model, graph, x_edge, vw)[val_scored], y[val_scored], classes)

    return _loop(model, cfg, epoch, validate, checkpoint)
