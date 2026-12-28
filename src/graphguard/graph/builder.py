"""Turn flow tables into directed multigraph snapshots.

Node = network address inside one time window. Edge = one flow, source -> destination.
Addresses only decide *which edges touch which node*; they are never a model input.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

NODE_FEATURES = [
    "out_flows", "in_flows", "out_peers", "in_peers", "out_ports", "in_ports",
    "out_bytes", "in_bytes", "out_packets", "in_packets", "out_mean_duration", "in_mean_duration",
    "out_flows_per_peer", "in_flows_per_peer", "out_port_spread", "in_port_spread", "reciprocity",
]
CONTEXT_FEATURES = [f"src_{f}" for f in NODE_FEATURES] + [f"dst_{f}" for f in NODE_FEATURES] + ["pair_flows", "pair_ports"]


@dataclass
class FlowGraph:
    """All windows stored together; ``ptr``-style offsets make window extraction O(1)."""
    edge_index: np.ndarray      # [2, E] global node ids
    x: np.ndarray               # [N, len(NODE_FEATURES)] log1p aggregates
    node_window: np.ndarray     # [N]
    node_address: np.ndarray    # [N] display only
    edge_window: np.ndarray     # [E]
    context: np.ndarray         # [E, len(CONTEXT_FEATURES)] endpoint + pair aggregates for tabular models

    @property
    def num_nodes(self):
        return len(self.x)


def _side(df, node, peer, prefix, n):
    g = df.groupby(node)
    out = pd.DataFrame(index=np.arange(n))
    out[f"{prefix}_flows"] = g.size()
    out[f"{prefix}_peers"] = df[[node, peer]].drop_duplicates().groupby(node).size()
    out[f"{prefix}_ports"] = df[[node, "destination_port"]].drop_duplicates().groupby(node).size()
    sent, recv = ("fwd", "bwd") if prefix == "out" else ("bwd", "fwd")
    out[f"{prefix}_bytes"] = g[f"total_length_of_{sent}_packets"].sum()
    out[f"{prefix}_packets"] = g[{"fwd": "total_fwd_packets", "bwd": "total_backward_packets"}[sent]].sum()
    out[f"{prefix}_mean_duration"] = g["flow_duration"].mean()
    return out.fillna(0.0)


def build_graph(df: pd.DataFrame, strategy: str = "window") -> FlowGraph:
    """Build node/edge tables.

    strategy="window": one graph per ``df['window']`` (used by all models).
    strategy="static": a single communication graph over the whole table (analysis only:
    it mixes past and future, so it must not feed a predictive model).
    """
    if strategy not in ("window", "static"):
        raise ValueError(strategy)
    win = df["window"].to_numpy("int64") if strategy == "window" else np.zeros(len(df), "int64")
    codes, addresses = pd.factorize(np.concatenate([df["source_ip"].to_numpy(object), df["destination_ip"].to_numpy(object)]))
    n_addr, m = len(addresses), len(df)
    key = np.concatenate([win, win]) * n_addr + codes
    uniq, node = np.unique(key, return_inverse=True)
    src, dst = node[:m], node[m:]
    t = df[["destination_port", "flow_duration", "total_fwd_packets", "total_backward_packets",
            "total_length_of_fwd_packets", "total_length_of_bwd_packets"]].reset_index(drop=True)
    t["s"], t["d"] = src, dst
    n = len(uniq)
    f = pd.concat([_side(t, "s", "d", "out", n), _side(t, "d", "s", "in", n)], axis=1)
    for p in ("out", "in"):
        f[f"{p}_flows_per_peer"] = f[f"{p}_flows"] / f[f"{p}_peers"].clip(lower=1)
        f[f"{p}_port_spread"] = f[f"{p}_ports"] / f[f"{p}_flows"].clip(lower=1)
    f["reciprocity"] = np.minimum(f["out_flows"], f["in_flows"]) / np.maximum(f["out_flows"], f["in_flows"]).clip(lower=1)
    x = np.log1p(f[NODE_FEATURES].to_numpy("float64")).astype("float32")
    pair = t.groupby(["s", "d"])["destination_port"]
    ctx = np.hstack([x[src], x[dst], np.log1p(pair.transform("size").to_numpy())[:, None],
                     np.log1p(pair.transform("nunique").to_numpy())[:, None]]).astype("float32")
    return FlowGraph(np.stack([src, dst]), x, (uniq // n_addr).astype("int64"), np.asarray(addresses)[uniq % n_addr], win, ctx)


def split_attacker(df: pd.DataFrame, k: int, seed: int = 0) -> pd.DataFrame:
    """Controlled perturbation: spread each malicious source over ``k`` addresses.

    Flow features are untouched; only topology changes. It asks how much a model relies on an attack
    coming from one address. The result is a stress test on modified data, never a real observation.
    """
    if k <= 1:
        return df
    out, bad = df.copy(), df["y"].to_numpy() == 1
    suffix = np.random.default_rng(seed).integers(0, k, bad.sum()).astype(str)
    out["source_ip"] = out["source_ip"].astype(object)
    out.loc[bad, "source_ip"] = out.loc[bad, "source_ip"].to_numpy(object) + "#" + suffix.astype(object)
    return out
