"""A trained detector and everything needed to use it, stored without pickle.

directory/
  metadata.json       kind, task, classes, threshold, calibration, provenance, file hashes
  preprocessor.json   fitted statistics
  model.{safetensors,ubj,skops}
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from safetensors.torch import load_file, save_file

from ..data.ingest import sha256
from ..data.preprocess import Preprocessor
from ..graph.builder import CONTEXT_FEATURES, FlowGraph, build_graph
from .gnn import MLP, EdgeGNN

KINDS = {  # name: (family, uses graph context as extra tabular columns)
    "logreg": ("sklearn", False), "random_forest": ("sklearn", False), "xgboost": ("xgboost", False),
    "mlp": ("mlp", False), "xgboost_graph": ("xgboost", True), "mlp_graph": ("mlp", True),
    "gcn": ("gnn", False), "sage": ("gnn", False), "gat": ("gnn", False),
}
DISPLAY = {"logreg": "Logistic Regression", "random_forest": "Random Forest", "xgboost": "XGBoost", "mlp": "MLP",
           "xgboost_graph": "XGBoost + graph features", "mlp_graph": "MLP + graph features",
           "gcn": "GCN", "sage": "GraphSAGE", "gat": "GAT", "attacker_ip_rule": "Attacker-IP rule"}
_TRUSTED = ["sklearn.tree._tree.Tree", "numpy.dtype", "sklearn._loss.link.LogitLink", "sklearn._loss.loss.HalfBinomialLoss"]


class Bundle:
    def __init__(self, kind: str, model, pre: Preprocessor, meta: dict | None = None):
        self.kind, self.model, self.pre = kind, model, pre
        self.family, self.uses_context = KINDS[kind]
        self.meta = {"kind": kind, "task": "binary", "classes": ["Benign", "Malicious"], "threshold": 0.5,
                     "calibration": None, **(meta or {})}

    # ---------- inputs ----------
    @property
    def input_names(self) -> list[str]:
        return self.pre.feature_names + (CONTEXT_FEATURES if self.uses_context else [])

    def tabular(self, df: pd.DataFrame, graph: FlowGraph | None = None, x=None) -> np.ndarray:
        x = self.pre.transform(df) if x is None else x
        if self.uses_context:
            x = np.hstack([x, (graph or build_graph(df)).context])
        return x

    # ---------- inference ----------
    def raw(self, df: pd.DataFrame, graph: FlowGraph | None = None, x=None) -> np.ndarray:
        """Class probabilities [n, classes]; the binary task returns [n, 2]."""
        if self.family == "gnn":
            graph = graph or build_graph(df)
            out = gnn_logits(self.model, graph, self.pre.transform(df) if x is None else x)
        elif self.family == "mlp":
            out = mlp_logits(self.model, self.tabular(df, graph, x))
        else:
            p = np.asarray(self.model.predict_proba(self.tabular(df, graph, x)), "float64")
            return p
        if out.shape[1] == 1:
            p = 1 / (1 + np.exp(-out[:, 0].astype("float64")))
            return np.stack([1 - p, p], 1)
        z = np.exp(out - out.max(1, keepdims=True)).astype("float64")
        return z / z.sum(1, keepdims=True)

    def malicious_score(self, df, graph=None, x=None) -> np.ndarray:
        """Uncalibrated P(malicious); ``metadata.threshold`` applies to this scale."""
        return 1 - self.raw(df, graph, x)[:, 0]

    def calibrate(self, score: np.ndarray) -> np.ndarray:
        c = self.meta.get("calibration")
        if not c:
            return score
        s = np.clip(score, 1e-7, 1 - 1e-7)
        return 1 / (1 + np.exp(-(c["a"] * np.log(s / (1 - s)) + c["b"])))

    # ---------- persistence ----------
    def save(self, path: Path):
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        self.pre.save(path / "preprocessor.json")
        if self.family in ("gnn", "mlp"):
            name = "model.safetensors"
            save_file({k: v.contiguous().cpu() for k, v in self.model.state_dict().items()}, path / name)
            self.meta["hparams"] = self.model.hparams
        elif self.family == "xgboost":
            name = "model.ubj"
            self.model.save_model(path / name)
        else:
            import skops.io as sio
            name = "model.skops"
            sio.dump(self.model, path / name, compression=8)
        self.meta["model_file"] = name
        self.meta["sha256"] = {f: sha256(path / f) for f in (name, "preprocessor.json")}
        (path / "metadata.json").write_text(json.dumps(self.meta, indent=2))

    @classmethod
    def load(cls, path: Path) -> "Bundle":
        path = Path(path)
        meta = json.loads((path / "metadata.json").read_text())
        for f, digest in meta["sha256"].items():
            if sha256(path / f) != digest:
                raise ValueError(f"Integrity check failed for {path / f}")
        kind, file = meta["kind"], path / meta["model_file"]
        family = KINDS[kind][0]
        if family == "gnn":
            model = EdgeGNN(**meta["hparams"])
            model.load_state_dict(load_file(file))
            model.eval()
        elif family == "mlp":
            model = MLP(**meta["hparams"])
            model.load_state_dict(load_file(file))
            model.eval()
        elif family == "xgboost":
            from xgboost import XGBClassifier
            model = XGBClassifier()
            model.load_model(file)
        else:
            import skops.io as sio
            unknown = [t for t in sio.get_untrusted_types(file=file) if t not in _TRUSTED]
            if unknown:
                raise ValueError(f"Refusing to load untrusted types: {unknown}")
            model = sio.load(file, trusted=_TRUSTED)
        return cls(kind, model, Preprocessor.load(path / "preprocessor.json"), meta)


def window_batches(graph: FlowGraph, windows: np.ndarray, per_batch: int):
    """Yield (node ids, edge ids) for groups of complete windows, using sorted lookups."""
    if not hasattr(graph, "_order"):
        graph._order = np.argsort(graph.edge_window, kind="stable")
        graph._sorted = graph.edge_window[graph._order]
    for i in range(0, len(windows), per_batch):
        group = windows[i:i + per_batch]
        edges = [graph._order[np.searchsorted(graph._sorted, w, "left"):np.searchsorted(graph._sorted, w, "right")] for w in group]
        nodes = [np.arange(np.searchsorted(graph.node_window, w, "left"), np.searchsorted(graph.node_window, w, "right")) for w in group]
        yield nodes, edges


def relabel(graph: FlowGraph, nodes: np.ndarray, edges: np.ndarray) -> torch.Tensor:
    return torch.from_numpy(np.searchsorted(nodes, graph.edge_index[:, edges]))


@torch.no_grad()
def gnn_logits(model, graph: FlowGraph, x_edge: np.ndarray, windows=None, per_batch: int = 8) -> np.ndarray:
    """Full-window inference. Memory is bounded by the largest window batch, not the dataset."""
    model.eval()
    dev = next(model.parameters()).device
    windows = np.unique(graph.edge_window) if windows is None else windows
    out = np.full((len(x_edge), model.hparams["classes"]), np.nan, "float32")
    for nodes, edges in window_batches(graph, windows, per_batch):
        n, e = np.sort(np.concatenate(nodes)), np.concatenate(edges)
        out[e] = model(torch.from_numpy(graph.x[n]).to(dev), relabel(graph, n, e).to(dev),
                       torch.from_numpy(x_edge[e]).to(dev)).cpu().numpy()
    return out


@torch.no_grad()
def mlp_logits(model, x: np.ndarray, batch: int = 65536) -> np.ndarray:
    model.eval()
    dev = next(model.parameters()).device
    return np.concatenate([model(torch.from_numpy(x[i:i + batch]).to(dev)).cpu().numpy() for i in range(0, len(x), batch)]) \
        if len(x) else np.zeros((0, model.hparams["classes"]), "float32")
