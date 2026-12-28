# Graph construction

Code: `src/graphguard/graph/builder.py`.

```mermaid
flowchart LR
  F[Flow table] --> W[Assign each flow to a one-minute window]
  W --> N[Node = address inside a window]
  W --> E[Edge = one flow, source to destination]
  N --> A[17 node aggregates]
  E --> X[Scaled flow features]
  A --> G[Directed multigraph per window]
  X --> G
```

* **Directed multigraph.** Every flow keeps its own edge, so 5,000 flows between two hosts are 5,000 edges. Nothing is merged before the model.
* **Node aggregates**, separately for sent and received traffic: flows, distinct peers, distinct destination ports, bytes, packets, mean duration, flows per peer, port spread; plus reciprocity. All are `log1p`-scaled.
* **No address reaches a model.** Addresses only decide which edges share a node. A test renames every address and checks that predictions do not change.
* **Graph context for tabular models.** `FlowGraph.context` gives each flow the aggregates of both endpoints plus the pair's flow and port count. Tabular models with this input separate "graph information helps" from "message passing helps".

## Strategies

| Strategy | Use | Note |
|---|---|---|
| `window` (default, 60 s) | all models | the shortest window that minute-resolution timestamps allow |
| `window` with another length | set `window_seconds` | rebuild the dataset afterwards |
| `static` | description in notebook 03 | mixes past and future, so it must not feed a predictor |

Snapshots are independent: the models do not carry memory from one minute to the next.

## Leakage

Splits assign whole windows. A window belongs to one partition, so no message can cross from test to training. `fit_gnn` asserts this and `tests/test_graph_models.py` checks that changing one window never changes another.

A flow's own attributes do influence the aggregates of its endpoints. This is intended: they are observed together at prediction time. Labels never enter the graph.

## Memory

All 484 graphs of the study take 15 MB for nodes and edge indices, plus 98 MB for the tabular context. Training loads 8 windows at a time and caps each at 4,000 sampled edges. Inference uses complete windows, so peak memory depends on the busiest minutes and not on the length of the capture.

## Limits of address-based graphs

* **NAT and proxies** merge many hosts into one node. In this dataset, 172.16.0.1 is the address of the lab firewall that the attacker's traffic passes through.
* **DHCP, mobility and IPv6 privacy addresses** split one host over several nodes.
* **Distributed or spoofed sources** spread the degree signal. The address-splitting test in notebook 09 measures this.
* **Aggregation** hides order within a minute, and a window boundary can cut an attack in two.
* A vantage point sees only its own traffic, so low degree can mean "not observed".
