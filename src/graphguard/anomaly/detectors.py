"""Unsupervised detectors, independent from the supervised models.

An anomaly is "unusual relative to reference traffic". It is not a verdict of maliciousness, so the
API reports ``anomaly`` and ``malicious`` as separate fields and ``triage`` keeps them apart.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from ..data.preprocess import Preprocessor
from ..graph.builder import NODE_FEATURES, FlowGraph, build_graph


class FlowIsolationForest:
    def __init__(self, seed: int = 0, trees: int = 200):
        self.model = IsolationForest(n_estimators=trees, max_samples=4096, random_state=seed, n_jobs=-1)

    def fit(self, x):
        self.model.fit(x)
        return self

    def score(self, x):
        return -self.model.score_samples(x)  # higher = more unusual


class RobustZ:
    """Statistical detector: mean of the ``top`` largest robust z-scores (median / MAD)."""

    def __init__(self, top: int = 5):
        self.top = top

    def fit(self, x):
        self.med = np.median(x, 0)
        mad = np.median(np.abs(x - self.med), 0) * 1.4826
        self.scale = np.where(mad > 1e-6, mad, np.maximum(x.std(0), 1.0))
        return self

    def z(self, x):
        return np.abs((x - self.med) / self.scale)

    def score(self, x):
        return np.sort(np.minimum(self.z(x), 50), 1)[:, -self.top:].mean(1)


class GraphStructureDetector:
    """Robust z-scores of node aggregates (degree, fan-out, port spread...) inside each window.

    Flow score = max(both endpoints unusual, pair flow count unusual). Requiring both endpoints keeps
    ordinary clients of a busy server from inheriting the server's degree.
    ``reasons`` says in words which aggregate deviates.
    """
    COLS = ["out_flows", "in_flows", "out_peers", "in_peers", "out_ports", "in_ports", "out_flows_per_peer", "in_flows_per_peer"]

    def fit(self, graph: FlowGraph, nodes: np.ndarray, edges: np.ndarray):
        self.idx = [NODE_FEATURES.index(c) for c in self.COLS]
        active = graph.x[nodes][:, self.idx]
        self.q50 = np.median(active, 0)
        self.q999 = np.quantile(active, 0.999, axis=0)
        pair = graph.context[edges, -2]
        self.p50, self.p999 = float(np.median(pair)), float(np.quantile(pair, 0.999))
        return self

    def node_z(self, graph):
        """1.0 = the 99.9th percentile of reference behaviour."""
        return np.maximum(0, (graph.x[:, self.idx] - self.q50) / np.maximum(self.q999 - self.q50, 0.5))

    def node_score(self, graph):
        return self.node_z(graph).max(1)

    def score(self, graph):
        n = self.node_score(graph)
        s, d = graph.edge_index
        pair = np.maximum(0, (graph.context[:, -2] - self.p50) / max(self.p999 - self.p50, 0.5))
        return np.maximum(np.minimum(n[s], n[d]), pair)

    def reasons(self, graph, node: int) -> list[str]:
        z = self.node_z(graph)[node]
        text = {"out_flows": "flows sent", "in_flows": "flows received", "out_peers": "distinct destinations", "in_peers": "distinct sources",
                "out_ports": "distinct ports contacted", "in_ports": "distinct ports reached", "out_flows_per_peer": "flows sent per destination",
                "in_flows_per_peer": "flows received per source"}
        return [f"{text[self.COLS[i]]}: {np.expm1(graph.x[node, self.idx[i]]):,.0f}, above the 99.9th percentile of attack-free traffic"
                for i in np.argsort(-z) if z[i] > 1][:3]


def combine(flags: dict[str, np.ndarray]) -> np.ndarray:
    """Overall anomaly flag: unusual structure, or both flow-level detectors agreeing.

    The two flow-level detectors look at the same evidence, so requiring agreement removes noise. The
    structural detector looks at different evidence and is therefore allowed to alert alone. A first version
    asked for any two of three; it cancelled the structural detector and found almost no attack.
    """
    return flags["graph_structure"] | (flags["isolation_forest"] & flags["statistical"])


def new_relationships(df: pd.DataFrame, reference: pd.DataFrame) -> np.ndarray:
    """True where the (source, destination) pair never appears in the reference traffic."""
    seen = pd.MultiIndex.from_frame(reference[["source_ip", "destination_ip"]].drop_duplicates())
    return ~pd.MultiIndex.from_frame(df[["source_ip", "destination_ip"]]).isin(seen)


def connectivity_changes(df: pd.DataFrame) -> pd.DataFrame:
    """Per node and window: Jaccard distance between consecutive active neighbour sets."""
    long = pd.concat([df[["window", "source_ip", "destination_ip"]].set_axis(["w", "n", "p"], axis=1),
                      df[["window", "destination_ip", "source_ip"]].set_axis(["w", "n", "p"], axis=1)])
    rows = []
    for node, part in long.drop_duplicates().groupby("n"):
        if part["w"].nunique() < 3:
            continue
        prev = None
        for w, peers in part.groupby("w")["p"]:
            cur = set(peers)
            if prev is not None:
                rows.append((node, w, 1 - len(cur & prev) / len(cur | prev), len(cur) - len(prev)))
            prev = cur
    return pd.DataFrame(rows, columns=["address", "window", "jaccard_distance", "peer_delta"])


def triage(anomaly: np.ndarray, malicious: np.ndarray, truth: np.ndarray | None = None) -> np.ndarray:
    """Keep four notions apart. Without ground truth nothing is ever called confirmed."""
    if truth is not None:
        return np.select([truth & (malicious | anomaly), truth, malicious | anomaly],
                         ["confirmed_malicious", "missed_attack", "false_positive"], "confirmed_benign")
    return np.select([malicious & anomaly, malicious, anomaly],
                     ["predicted_malicious_and_anomalous", "predicted_malicious", "anomaly_unclassified"], "no_finding")


class AnomalyEngine:
    """Fitted on reference traffic; thresholds are quantiles of that reference, not of labels."""

    def __init__(self, quantile: float = 0.99):
        self.quantile = quantile

    def fit(self, df: pd.DataFrame, pre: Preprocessor, graph: FlowGraph | None = None, rows: np.ndarray | None = None, seed: int = 0):
        rows = np.ones(len(df), bool) if rows is None else rows
        graph = graph or build_graph(df)
        self.pre, x = pre, pre.transform(df[rows])
        nodes = np.unique(graph.edge_index[:, rows])
        self.forest, self.stat = FlowIsolationForest(seed).fit(x), RobustZ().fit(x)
        self.structure = GraphStructureDetector().fit(graph, nodes, np.flatnonzero(rows))
        ref = {"isolation_forest": self.forest.score(x), "statistical": self.stat.score(x), "graph_structure": self.structure.score(graph)[rows]}
        self.thresholds = {k: float(np.quantile(v, self.quantile)) for k, v in ref.items()}
        return self

    def scores(self, df, graph: FlowGraph | None = None, x=None) -> dict[str, np.ndarray]:
        graph, x = graph or build_graph(df), self.pre.transform(df) if x is None else x
        return {"isolation_forest": self.forest.score(x), "statistical": self.stat.score(x), "graph_structure": self.structure.score(graph)}

    def save(self, path: Path):
        import skops.io as sio
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        self.pre.save(path / "preprocessor.json")
        sio.dump(self.forest.model, path / "forest.skops", compression=8)
        s = self.structure
        (path / "anomaly.json").write_text(json.dumps({
            "quantile": self.quantile, "thresholds": self.thresholds, "stat": {"med": self.stat.med.tolist(), "scale": self.stat.scale.tolist()},
            "structure": {"q50": s.q50.tolist(), "q999": s.q999.tolist(), "p50": s.p50, "p999": s.p999}}))

    @classmethod
    def load(cls, path: Path):
        import skops.io as sio
        path, trusted = Path(path), ["sklearn.tree._tree.Tree", "numpy.dtype", "numpy.random.mtrand.RandomState"]
        unknown = [t for t in sio.get_untrusted_types(file=path / "forest.skops") if t not in trusted]
        if unknown:
            raise ValueError(f"Refusing to load untrusted types: {unknown}")
        d, e = json.loads((path / "anomaly.json").read_text()), None
        e = cls(d["quantile"])
        e.pre, e.thresholds = Preprocessor.load(path / "preprocessor.json"), d["thresholds"]
        e.forest = FlowIsolationForest()
        e.forest.model = sio.load(path / "forest.skops", trusted=trusted)
        e.stat = RobustZ()
        e.stat.med, e.stat.scale = np.array(d["stat"]["med"]), np.array(d["stat"]["scale"])
        s = e.structure = GraphStructureDetector()
        s.idx = [NODE_FEATURES.index(c) for c in s.COLS]
        s.q50, s.q999 = np.array(d["structure"]["q50"]), np.array(d["structure"]["q999"])
        s.p50, s.p999 = d["structure"]["p50"], d["structure"]["p999"]
        return e
