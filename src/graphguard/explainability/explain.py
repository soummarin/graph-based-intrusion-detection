"""Prediction explanations. They describe model behaviour, not causes of an attack."""
from __future__ import annotations

import numpy as np
import pandas as pd
import torch

from ..graph.builder import NODE_FEATURES, FlowGraph
from ..models.bundle import Bundle

CAVEAT = ("This explains what the model used, not why the traffic occurred. Correlated features can share or swap "
          "credit, and attention weights are not evidence of importance on their own.")


# ---------------------------------------------------------------- SHAP
def shap_values(bundle: Bundle, x: np.ndarray, background: np.ndarray | None = None) -> tuple[np.ndarray, float]:
    """SHAP values in log-odds (LR, XGBoost, MLP) or probability (random forest) for the malicious class."""
    import shap

    if bundle.family == "gnn":
        raise ValueError("SHAP is supported for tabular models only")
    if bundle.family == "xgboost" or bundle.kind == "random_forest":
        e = shap.TreeExplainer(bundle.model)
        v = np.asarray(e.shap_values(x, check_additivity=False))
        base = np.atleast_1d(e.expected_value)
        if v.ndim == 3:   # [n, features, classes]: malicious = minus the benign class
            return (v[:, :, 1], float(base[1])) if v.shape[2] == 2 else (-v[:, :, 0], float(-base[0]))
        return v, float(base[-1])
    background = x if background is None else background
    if bundle.kind == "logreg":
        coef = bundle.model.coef_[0] if len(bundle.model.classes_) == 2 else -bundle.model.coef_[0]
        inter = bundle.model.intercept_[0] if len(bundle.model.classes_) == 2 else -bundle.model.intercept_[0]
        mean = background.mean(0)   # exact interventional SHAP for a linear model
        return (x - mean) * coef, float(inter + mean @ coef)
    e = shap.GradientExplainer(bundle.model, torch.from_numpy(background))
    v = np.asarray(e.shap_values(torch.from_numpy(x), nsamples=200, rseed=0))
    v = v[..., 0] if v.ndim == 3 else v
    with torch.no_grad():
        base = float(bundle.model(torch.from_numpy(background))[:, 0].mean())
    return (v, base) if bundle.meta["task"] == "binary" else (-v, -base)


def top_contributions(names, values, inputs, k: int = 10) -> list[dict]:
    return [{"feature": names[i], "contribution": float(values[i]), "scaled_value": float(inputs[i])}
            for i in np.argsort(-np.abs(values))[:k]]


# ---------------------------------------------------------------- graphs
def subgraph(graph: FlowGraph, row: int, hops: int = 2, max_edges: int = 1500, seed: int = 0):
    """k-hop neighbourhood of a flow inside its own window. Large ones are sampled (reported)."""
    pool = np.flatnonzero(graph.edge_window == graph.edge_window[row])
    s, d = graph.edge_index[:, pool]
    nodes = np.unique(graph.edge_index[:, row])
    for _ in range(hops - 1):
        hit = np.isin(s, nodes) | np.isin(d, nodes)
        nodes = np.unique(np.concatenate([s[hit], d[hit], nodes]))
    edges = pool[np.isin(s, nodes) | np.isin(d, nodes)]
    total = len(edges)
    if total > max_edges:
        edges = np.random.default_rng(seed).choice(edges[edges != row], max_edges - 1, replace=False)
        edges = np.append(edges, row)
    edges = np.sort(edges)
    nodes = np.unique(graph.edge_index[:, edges])
    return nodes, edges, total


class _FlowLogit(torch.nn.Module):
    def __init__(self, model, multiclass):
        super().__init__()
        self.model, self.multiclass = model, multiclass

    def forward(self, x, edge_index, edge_attr, target):
        out = self.model(x, edge_index, edge_attr, target)
        return -torch.log_softmax(out, 1)[:, :1] if self.multiclass else out


def explain_gnn(bundle: Bundle, graph: FlowGraph, x_edge: np.ndarray, row: int, epochs: int = 100, seed: int = 0) -> dict:
    """GNNExplainer for one flow: soft masks over flows and node aggregates, plus a deletion check."""
    if bundle.family != "gnn":
        raise ValueError("Graph explanations need a GNN model")
    torch.manual_seed(seed)
    nodes, edges, total = subgraph(graph, row, bundle.model.hparams["layers"])
    ei = torch.from_numpy(np.searchsorted(nodes, graph.edge_index[:, edges]))
    x, ea = torch.from_numpy(graph.x[nodes]), torch.from_numpy(x_edge[edges])
    target = torch.tensor([int(np.flatnonzero(edges == row)[0])])
    model = _EdgeMaskable(bundle.model, bundle.meta["task"] == "multiclass")
    # PyG's built-in edge mask is indexed by edge_index column, but our encoder sends each flow's message in
    # both directions. We therefore optimise the same GNNExplainer objective with one gate per flow.
    gate, node_mask = _optimise_masks(model, x, ei, ea, target, epochs)
    with torch.no_grad():
        full = float(model(x, ei, ea, target)[0, 0])
        k = max(1, int(0.1 * len(edges)))
        order = torch.argsort(gate, descending=True)
        order = order[order != target[0]][:k]
        rnd = torch.randperm(len(edges))
        rnd = rnd[rnd != target[0]][:k]
        drop = lambda idx: float(model(x, ei, ea, target, torch.ones(len(edges)).index_fill(0, idx, 0.0))[0, 0])
        without_top, without_rnd = drop(order), drop(rnd)
    imp = gate.numpy()
    flows = pd.DataFrame({"row": edges, "importance": imp, "s": graph.edge_index[0, edges], "d": graph.edge_index[1, edges]})
    agg = flows.groupby(["s", "d"]).agg(importance=("importance", "max"), flows=("row", "size")).reset_index()
    agg["source"], agg["target"] = graph.node_address[agg["s"]], graph.node_address[agg["d"]]
    node_imp = node_mask.mean(1).numpy()
    ends = [int(np.flatnonzero(nodes == n)[0]) for n in graph.edge_index[:, row]]
    return {
        "method": "GNNExplainer objective, one gate per flow", "logit": full, "subgraph_flows": int(total), "explained_flows": len(edges),
        "sampled": bool(total > len(edges)),
        "nodes": [{"address": str(graph.node_address[n]), "importance": float(v), "is_endpoint": i in ends}
                  for i, (n, v) in enumerate(zip(nodes, node_imp))],
        "edges": agg.nlargest(60, "importance")[["source", "target", "importance", "flows"]].to_dict("records"),
        "node_features": {side: sorted(({"feature": f, "importance": float(v), "value": float(np.expm1(graph.x[nodes[e], j]))}
                                        for j, (f, v) in enumerate(zip(NODE_FEATURES, node_mask[e].numpy()))), key=lambda r: -r["importance"])[:6]
                          for side, e in zip(("source", "destination"), ends)},
        "edge_features": edge_attribution(bundle, x, ei, ea, target),
        "fidelity": {"logit": full, "logit_without_top10pct_flows": without_top, "logit_without_random10pct_flows": without_rnd},
        "caveat": CAVEAT,
    }


class _EdgeMaskable(torch.nn.Module):
    """The trained GNN with an optional per-flow gate that scales that flow's messages in both directions."""

    def __init__(self, model, multiclass):
        super().__init__()
        self.inner, self.model = _FlowLogit(model, multiclass), model

    def forward(self, x, edge_index, edge_attr, target, gate=None):
        if gate is None:
            return self.inner(x, edge_index, edge_attr, target)
        both = torch.cat([gate, gate])
        handles = []
        for conv in self.model.convs:
            def hook(module, inputs, out, g=both):
                extra = out.size(0) - len(g)   # GCN appends self-loops
                w = torch.cat([g, g.new_ones(extra)]) if extra > 0 else g
                return out * w.view(-1, *([1] * (out.dim() - 1)))
            handles.append(conv.register_message_forward_hook(hook))
        try:
            return self.inner(x, edge_index, edge_attr, target)
        finally:
            for h in handles:
                h.remove()


def _optimise_masks(model, x, ei, ea, target, epochs, lr=0.05, size=0.05, ent=0.1):
    """GNNExplainer objective (Ying et al., 2019): keep the prediction while shrinking both masks."""
    with torch.no_grad():
        goal = model(x, ei, ea, target)
    e = torch.nn.Parameter(torch.randn(ei.size(1)) * 0.1 + 1.0)
    n = torch.nn.Parameter(torch.randn_like(x) * 0.1 + 1.0)
    opt = torch.optim.Adam([e, n], lr=lr)
    H = lambda m: (-m * torch.log(m + 1e-9) - (1 - m) * torch.log(1 - m + 1e-9)).mean()
    for _ in range(epochs):
        opt.zero_grad()
        ge, gn = torch.sigmoid(e), torch.sigmoid(n)
        fit = ((model(x * gn, ei, ea, target, ge) - goal) ** 2).mean() / (goal.abs().mean() + 1)
        (fit + size * (ge.mean() + gn.mean()) * 10 + ent * (H(ge) + H(gn))).backward()
        opt.step()
    return torch.sigmoid(e).detach(), torch.sigmoid(n).detach()


def edge_attribution(bundle: Bundle, x, ei, ea, target, k: int = 10, steps: int = 32) -> list[dict]:
    """Integrated gradients of the flow's own attributes (baseline: training mean)."""
    model = _FlowLogit(bundle.model, bundle.meta["task"] == "multiclass")
    total = torch.zeros(ea.size(1))
    for a in torch.linspace(1 / steps, 1, steps):
        own = (ea[target] * a).clone().requires_grad_(True)
        attr = ea.clone()
        attr = torch.cat([attr[:target], own, attr[target + 1:]])
        total += torch.autograd.grad(model(x, ei, attr, target).sum(), own)[0][0]
    v = (total / steps * ea[target][0]).numpy()
    return top_contributions(bundle.pre.feature_names, v, ea[target][0].numpy(), k)


@torch.no_grad()
def attention(bundle: Bundle, graph: FlowGraph, x_edge: np.ndarray, row: int) -> list[dict]:
    """GAT only: last-layer attention on messages arriving at the flow's two endpoints."""
    if bundle.kind != "gat":
        raise ValueError("Attention weights exist only for the GAT model")
    nodes, edges, _ = subgraph(graph, row, bundle.model.hparams["layers"])
    ei = torch.from_numpy(np.searchsorted(nodes, graph.edge_index[:, edges]))
    _, att = bundle.model.encode(torch.from_numpy(graph.x[nodes]), ei, torch.from_numpy(x_edge[edges]), return_attention=True)
    _m, a = len(edges), att[-1].numpy()
    recv, send = np.concatenate([ei[1], ei[0]]), np.concatenate([ei[0], ei[1]])
    ends = np.searchsorted(nodes, graph.edge_index[:, row])
    d = pd.DataFrame({"to": recv, "sender_id": send, "a": a, "n": 1})
    d = d[d["to"].isin(ends)].groupby(["to", "sender_id"]).agg(attention=("a", "sum"), flows=("n", "sum")).reset_index()
    d["uniform"] = d["flows"] / d.groupby("to")["flows"].transform("sum")
    addr = graph.node_address[nodes]
    return [{"receiver": str(addr[r.to]), "sender": str(addr[r.sender_id]), "attention": float(r.attention), "flows": int(r.flows),
             "uniform_share": float(r.uniform)} for r in d.nlargest(20, "attention").itertuples(index=False)]
