# Models

All settings are in `configs/default.yaml`. Every model exists for binary and family classification.

| Model | Input | Structure | Training |
|---|---|---|---|
| Logistic regression | 50 flow features | linear | C = 1 |
| Random forest | flow features | 100 trees, depth 18 | |
| XGBoost | flow features | up to 300 trees, depth 7 | early stopping, 25 rounds |
| MLP | flow features | 128, 64 | AdamW, batch 4096 |
| XGBoost, MLP + graph features | flow features + 36 graph values | as above | as above |
| GCN | graph | 2 layers, 64 units, about 21,000 parameters | AdamW, 8 windows per batch |
| GraphSAGE | graph | 2 layers, 64 units, mean aggregation, at most 64 sampled flows per node, about 49,000 parameters | as GCN |
| GAT | graph | 2 GATv2 layers, 4 heads, about 50,000 parameters | as GCN |

The number of flow features (50 for "later in time") depends on which correlated columns the training data removes.

## GNN for flow classification

1. Node aggregates are projected to 64 units.
2. Messages travel along and against every flow. In GraphSAGE and GAT they carry the flow's attributes and a direction flag. GCN uses only the connections.
3. Each layer has a residual connection, LayerNorm and dropout.
4. The head receives `[source, destination, flow features]` and returns one output **per flow**.

Training uses a learning-rate scheduler, gradient clipping, early stopping and restoration of the best weights. CUDA is used when available.

## Saved models

Each folder in `artifacts/` holds `metadata.json` (classes, threshold, calibration, parameters, data hash, test metrics, file hashes), `preprocessor.json` and the weights. They come from the *later in time* protocol, seed 0.

```python
from graphguard.models.bundle import Bundle
bundle = Bundle.load("artifacts/sage_binary")     # verifies hashes, never unpickles
scores = bundle.malicious_score(flows)             # cleaned table with a "window" column
```

## Anomaly detectors

`artifacts/anomaly_engine` holds an Isolation Forest, a robust z-score detector and a graph-structure detector, fitted on attack-free training minutes. Alert levels are the 99th percentile of that reference.

## Explanations

| Method | Models | Note |
|---|---|---|
| SHAP | tabular | exact for linear and tree models, expected gradients for the MLP |
| GNNExplainer objective | GNN | one gate per flow. PyG's own edge mask treats the two directions of a flow as separate edges, so the objective of Ying et al. (2019) is optimised directly |
| Integrated gradients | GNN | for the flow's own attributes |
| Attention | GAT | shown next to an equal share, never as an explanation by itself |

Neighbourhoods above 1,500 flows are sampled, and the interface says so. Each graph explanation includes a deletion test and says when it fails.
