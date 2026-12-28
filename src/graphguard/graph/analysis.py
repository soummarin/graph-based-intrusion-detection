"""Classical graph analysis with NetworkX."""
from __future__ import annotations

import networkx as nx
import numpy as np
import pandas as pd


def to_networkx(df: pd.DataFrame) -> nx.DiGraph:
    """Collapse parallel flows into weighted directed edges."""
    agg = df.groupby(["source_ip", "destination_ip"], observed=True).agg(
        flows=("flow_duration", "size"), ports=("destination_port", "nunique"),
        bytes=("total_length_of_fwd_packets", "sum")).reset_index()
    g = nx.DiGraph()
    g.add_weighted_edges_from(agg[["source_ip", "destination_ip", "flows"]].itertuples(index=False), weight="flows")
    nx.set_edge_attributes(g, {(r.source_ip, r.destination_ip): {"ports": int(r.ports), "bytes": float(r.bytes)}
                               for r in agg.itertuples()})
    return g


def graph_stats(g: nx.DiGraph) -> dict:
    if not g:
        return {"nodes": 0, "edges": 0}
    u = g.to_undirected()
    comps = [len(c) for c in nx.connected_components(u)]
    return {"nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
            "flows": int(sum(d["flows"] for _, _, d in g.edges(data=True))),
            "density": nx.density(g), "reciprocity": nx.overall_reciprocity(g) if g.number_of_edges() else 0.0,
            "components": len(comps), "largest_component": max(comps),
            "avg_clustering": nx.average_clustering(u), "max_in_degree": max(d for _, d in g.in_degree()),
            "max_out_degree": max(d for _, d in g.out_degree())}


def centrality(g: nx.DiGraph, betweenness_k: int = 200, seed: int = 0) -> pd.DataFrame:
    k = min(betweenness_k, g.number_of_nodes())
    return pd.DataFrame({
        "in_degree": dict(g.in_degree()), "out_degree": dict(g.out_degree()),
        "in_flows": dict(g.in_degree(weight="flows")), "out_flows": dict(g.out_degree(weight="flows")),
        "pagerank": nx.pagerank(g, weight="flows"),
        "betweenness": nx.betweenness_centrality(g, k=k, seed=seed),
    }).rename_axis("address").sort_values("pagerank", ascending=False)


def communities(g: nx.DiGraph, seed: int = 0) -> list[set]:
    return sorted(nx.community.louvain_communities(g.to_undirected(), weight="flows", seed=seed), key=len, reverse=True)


def suspicious_patterns(g: nx.DiGraph) -> list[dict]:
    """Transparent rules describing structure. They are leads to review, not verdicts."""
    if not g:
        return []
    found = []
    flows = np.array([d["flows"] for _, _, d in g.edges(data=True)])
    heavy = max(100.0, float(np.quantile(flows, 0.99)))
    for u, v, d in g.edges(data=True):
        if d["ports"] >= 50 and d["ports"] / d["flows"] > 0.3:
            found.append({"pattern": "vertical_scan", "source": u, "target": v,
                          "detail": f"{d['ports']} distinct ports over {d['flows']} flows"})
        elif d["flows"] >= heavy and d["ports"] <= 3:
            found.append({"pattern": "single_service_flood", "source": u, "target": v,
                          "detail": f"{d['flows']} flows to {d['ports']} port(s)"})
    out = dict(g.out_degree())
    cut = max(50.0, float(np.quantile(list(out.values()), 0.99)))
    for n, deg in out.items():
        if deg >= cut:
            found.append({"pattern": "high_fan_out", "source": n, "target": None, "detail": f"{deg} distinct destinations"})
    return found


def window_series(df: pd.DataFrame) -> pd.DataFrame:
    """Graph-level statistics for each time window."""
    rows = []
    for (w, cap), part in df.groupby(["window", "capture"], observed=True):
        s = graph_stats(to_networkx(part))
        rows.append({"window": w, "capture": cap, "t": part["timestamp"].min(),
                     **({"attacks": int(part["y"].sum())} if "y" in part else {}), **s})
    return pd.DataFrame(rows)
