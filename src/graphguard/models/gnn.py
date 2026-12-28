"""Edge-level flow classifiers built with PyTorch Geometric.

All three share one head: logit(flow) = MLP([h_source || h_destination || flow_features]).
The prediction is made per *edge* (flow). Nodes are never classified.
"""
from __future__ import annotations

import torch
from torch import nn
from torch_geometric.nn import GATv2Conv, GCNConv, MessagePassing


class EdgeSAGEConv(MessagePassing):
    """GraphSAGE mean aggregation whose messages carry flow attributes (E-GraphSAGE style)."""

    def __init__(self, dim_in: int, dim_edge: int, dim_out: int):
        super().__init__(aggr="mean")
        self.msg = nn.Linear(dim_in + dim_edge, dim_out)
        self.upd = nn.Linear(dim_in + dim_out, dim_out)

    def forward(self, x, edge_index, edge_attr):
        return self.upd(torch.cat([x, self.propagate(edge_index, x=x, edge_attr=edge_attr)], -1))

    def message(self, x_j, edge_attr):
        return torch.relu(self.msg(torch.cat([x_j, edge_attr], -1)))


def sample_incident(edge_index, fanout: int):
    """Uniformly keep at most ``fanout`` incoming messages per node (GraphSAGE neighbour sampling)."""
    m = edge_index.size(1)
    perm = torch.randperm(m, device=edge_index.device)
    dst, order = edge_index[1][perm].sort(stable=True)
    counts = torch.bincount(dst)
    start = torch.cumsum(counts, 0) - counts
    rank = torch.arange(m, device=dst.device) - start[dst]
    return perm[order[rank < fanout]]


class EdgeGNN(nn.Module):
    """kind in {"gcn", "sage", "gat"}."""

    def __init__(self, kind: str, node_dim: int, edge_dim: int, classes: int = 1, hidden: int = 64,
                 layers: int = 2, heads: int = 4, dropout: float = 0.2, fanout: int | None = None):
        super().__init__()
        self.hparams = dict(kind=kind, node_dim=node_dim, edge_dim=edge_dim, classes=classes, hidden=hidden,
                            layers=layers, heads=heads, dropout=dropout, fanout=fanout)
        self.kind, self.fanout = kind, fanout
        self.node_in = nn.Linear(node_dim, hidden)
        # +1: direction flag, because messages travel both along and against each flow
        self.edge_in = nn.Linear(edge_dim + 1, hidden) if kind != "gcn" else None
        make = {"gcn": lambda: GCNConv(hidden, hidden),
                "sage": lambda: EdgeSAGEConv(hidden, hidden, hidden),
                "gat": lambda: GATv2Conv(hidden, hidden // heads, heads=heads, edge_dim=hidden, add_self_loops=False,
                                         residual=True)}[kind]
        self.convs = nn.ModuleList(make() for _ in range(layers))
        self.norms = nn.ModuleList(nn.LayerNorm(hidden) for _ in range(layers))
        self.drop = nn.Dropout(dropout)
        self.head = nn.Sequential(nn.Linear(2 * hidden + edge_dim, hidden), nn.ReLU(), nn.Dropout(dropout),
                                  nn.Linear(hidden, classes))

    def encode(self, x, edge_index, edge_attr, return_attention: bool = False):
        both = torch.cat([edge_index, edge_index.flip(0)], 1)
        e = None
        if self.edge_in is not None:
            flag = torch.cat([edge_attr.new_zeros(len(edge_attr), 1), edge_attr.new_ones(len(edge_attr), 1)])
            e = torch.relu(self.edge_in(torch.cat([torch.cat([edge_attr, edge_attr]), flag], 1)))
        h, attention = torch.relu(self.node_in(x)), []
        for conv, norm in zip(self.convs, self.norms):
            ei, ea = both, e
            if self.fanout and self.training:
                keep = sample_incident(both, self.fanout)
                ei, ea = both[:, keep], None if e is None else e[keep]
            if self.kind == "gcn":
                z = conv(h, ei)
            elif self.kind == "gat" and return_attention:
                z, (_, alpha) = conv(h, ei, ea, return_attention_weights=True)
                attention.append(alpha.mean(1))
            else:
                z = conv(h, ei, ea)
            h = self.drop(torch.relu(norm(z))) + h
        return (h, attention) if return_attention else h

    def forward(self, x, edge_index, edge_attr, target=None):
        """``target``: optional edge positions to classify; all edges still pass messages."""
        h = self.encode(x, edge_index, edge_attr)
        src, dst = edge_index if target is None else edge_index[:, target]
        attr = edge_attr if target is None else edge_attr[target]
        return self.head(torch.cat([h[src], h[dst], attr], 1))


class MLP(nn.Module):
    def __init__(self, dim_in: int, classes: int = 1, hidden=(128, 64), dropout: float = 0.2):
        super().__init__()
        self.hparams = dict(dim_in=dim_in, classes=classes, hidden=list(hidden), dropout=dropout)
        dims, layers = [dim_in, *hidden], []
        for a, b in zip(dims, dims[1:]):
            layers += [nn.Linear(a, b), nn.ReLU(), nn.Dropout(dropout)]
        self.net = nn.Sequential(*layers, nn.Linear(dims[-1], classes))

    def forward(self, x):
        return self.net(x)
