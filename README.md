# GraphGuard AI

**Graph-based network intrusion detection: a controlled study and a working analysis platform.**

![Network graph of an attack minute](docs/screenshots/graph.png)

## Demo

![Demo of the platform](docs/demo/demo.gif)

Recorded from the local platform on the included demo file. The GAT model classifies the flows, then the graph, one explanation and the model comparison are shown. Waiting time is cut.

## Research question

Can graph-based machine learning detect malicious network behaviour more effectively than conventional tabular machine learning?

**Short answer, on three CIC-IDS2017 captures:** graph neural networks rank flows from *unseen* attack families better than flow-only models, but not in the usual evaluation, where everything scores near 100%, including a rule that knows one IP address. Much of the gain comes from graph *information*, not from message passing. Alert thresholds do not carry over to new attacks.

| PR-AUC, mean of 3 seeds | Later in time | Unseen DDoS | Unseen port scan | Unseen web attack |
|---|---|---|---|---|
| Attacker-IP rule (shortcut control) | 0.983 | 0.999 | 1.000 | 0.986 |
| Random Forest | 0.998 | 0.864 | 0.980 | 0.918 |
| XGBoost | 0.998 | 0.911 | 0.819 | 0.890 |
| MLP | 0.997 | 0.913 | 0.693 | 0.659 |
| MLP + graph features | 1.000 | 1.000 | 0.960 | 0.930 |
| GCN | 1.000 | 1.000 | 0.994 | 0.984 |
| GraphSAGE | 1.000 | 1.000 | 0.944 | 0.985 |
| GAT | 1.000 | 1.000 | 0.988 | 0.997 |

**Read these numbers with three facts in mind.**

1. **One address attacks one server in all captures.** When the same scan is spread over 256 addresses, GAT falls from 0.988 to 0.742, below Random Forest.
2. **Ranking is not deciding.** At the validation threshold, every GNN misses most of the unseen port scan (mean recall 0.00 to 0.24).
3. **Graphs can hurt.** GraphSAGE misses 20 of 21 SQL injections; XGBoost misses 3.

Full tables: [docs/EXPERIMENTAL_RESULTS.md](docs/EXPERIMENTAL_RESULTS.md). Reasoning: [notebook 09](notebooks/09_final_comparative_study.ipynb).

## What is in the project

* **A leakage-aware evaluation.** Whole minutes are assigned to partitions, near-duplicates are never scored, and automatic checks stop a leaky split. This matters: the port scan's 158,930 flows contain 1,841 distinct records.
* **Controls that could prove the idea wrong:** a shortcut rule, tabular models with graph features, and a stress test that splits the attacker's address.
* **Nine classifiers** (Logistic Regression, Random Forest, XGBoost, MLP, XGBoost and MLP with graph features, GCN, GraphSAGE, GAT) and three unsupervised anomaly detectors.
* **Explanations that test themselves:** SHAP, a GNNExplainer implementation with a deletion test, and attention next to an equal share.
* **Ten executed notebooks** that share one Python package.
* **A web platform:** FastAPI, PostgreSQL, and a 13-page React client that runs the same code as the research.

## Quick start

Requirements: Python 3.11 to 3.13, Node 22.12 or newer, PostgreSQL 14 or newer, 8 GB RAM, 8 GB disk. No GPU is needed.

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install "torch>=2.4,<2.10" --index-url https://download.pytorch.org/whl/cpu   # CPU only; skip this line for CUDA
pip install -r requirements.txt
```

`requirements.lock.txt` lists the exact versions used for the published results (Python 3.12, Linux).

### Run the platform

Trained models are included, so no dataset or training is required.

```bash
createuser graphguard --pwprompt && createdb graphguard -O graphguard
cp .env.example .env                          # put the password into GG_DATABASE_URL
alembic upgrade head
cd frontend && npm ci && npm run build && cd ..
uvicorn backend.app.main:app --port 8000
```

Open http://localhost:8000 and create the administrator account. On **Datasets**, upload `datasets/demo/heldout_mixed_attacks.csv` (12,484 original flows from test minutes) and choose *Preprocess*. Then run a model on **Threat detection**.

For frontend development, run `npm run dev` in `frontend/` next to the API. For a separate worker, set `GG_EMBEDDED_WORKER=false` and start `python -m backend.app.workers.jobs`.

### Docker

```bash
cp .env.example .env      # change POSTGRES_PASSWORD
docker compose up --build
```

The Docker files have not been built yet, because the development machine could not reach Docker Hub.

### Reproduce the study

```bash
python scripts/download_data.py        # three verified files, 260 MB
python scripts/prepare_data.py         # 15 s
python scripts/run_experiments.py      # 150 runs, about 1 hour on 2 CPU cores; resumes if interrupted
python scripts/run_experiments.py --task multiclass    # 27 runs, 10 to 15 minutes
python scripts/run_anomaly.py
python scripts/make_demo.py
python scripts/execute_notebooks.py    # notebooks 00 to 09 in order, 10 to 15 minutes
```

In a clean copy, the processed dataset was byte-identical, and XGBoost and Random Forest scores matched to six decimals. GNN scores can move slightly between runs on several CPU threads (0.003 PR-AUC for the GAT run that was repeated).

`results/runs` is included. Add `--force` to recompute runs that already exist. With a GPU, add `--config full` for larger networks; CUDA is detected automatically. To use all eight CIC-IDS2017 files, see [docs/DATASET_DOCUMENTATION.md](docs/DATASET_DOCUMENTATION.md).

## Notebooks

| | Notebook | Content |
|---|---|---|
| 00 | [Overview and setup](notebooks/00_research_overview_and_setup.ipynb) | question, method, provenance, environment |
| 01 | [Data audit](notebooks/01_dataset_exploration_and_audit.ipynb) | imbalance, duplicates, the single attacker |
| 02 | [Preprocessing and leakage](notebooks/02_preprocessing_and_leakage.ipynb) | splits, leakage tests |
| 03 | [Graph construction](notebooks/03_graph_construction_and_analysis.ipynb) | strategies, topology, structure of attacks |
| 04 | [Classical baselines](notebooks/04_classical_ml_baselines.ipynb) | tuning, errors, importance |
| 05 | [Deep learning baseline](notebooks/05_deep_learning_baseline.ipynb) | MLP with and without graph features |
| 06 | [Graph neural networks](notebooks/06_graph_neural_networks.ipynb) | GCN, GraphSAGE, GAT |
| 07 | [Explainability](notebooks/07_explainability.ipynb) | SHAP, GNNExplainer, attention, faithfulness |
| 08 | [Anomaly detection](notebooks/08_anomaly_detection.ipynb) | three detectors, clean and contaminated reference |
| 09 | [Comparative study](notebooks/09_final_comparative_study.ipynb) | all results, stress test, answer |

## How a flow becomes a graph

```mermaid
flowchart LR
  A[Flows of one minute] --> B[Addresses become nodes]
  A --> C[Each flow becomes a directed edge]
  B --> D[Node aggregates: degrees, peers, ports, volume]
  C --> E[Flow features]
  D --> F[GNN] 
  E --> F
  F --> G["MLP on source, destination and flow"]
  G --> H[One prediction per flow]
```

IP addresses, ports, timestamps and flow IDs are never model inputs.

## Dataset

CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick ([official page](https://www.unb.ca/cic/datasets/ids-2017.html)). Please cite Sharafaldin, Lashkari and Ghorbani, ICISSP 2018. Raw data is not included, except for the small demo file.

## Tests

```bash
createdb graphguard_test -O graphguard
export GG_TEST_DATABASE_URL=postgresql+psycopg://graphguard:PASSWORD@localhost:5432/graphguard_test
python -m pytest                       # research code and API; database tests skip without PostgreSQL
cd frontend && npm test                # components
npx playwright install chromium && npm run e2e    # full workflow; needs a running server with an empty database
```

One test is an *expected failure* on purpose. It documents that XGBoost with graph features misses most attacks in the demo file. Last results: [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Screens

| Explanation of one flow | Model comparison |
|---|---|
| ![Explanation](docs/screenshots/explanation.png) | ![Comparison](docs/screenshots/comparison.png) |

## Documentation

[Architecture](docs/ARCHITECTURE.md) | [Methodology](docs/RESEARCH_METHODOLOGY.md) | [Dataset](docs/DATASET_DOCUMENTATION.md) | [Graph construction](docs/GRAPH_CONSTRUCTION.md) | [Models](docs/MODEL_DOCUMENTATION.md) | [Results](docs/EXPERIMENTAL_RESULTS.md) | [API](docs/API_DOCUMENTATION.md) | [Limitations](docs/LIMITATIONS.md)

## Future research

All eight captures and the corrected release of the dataset; a second network; holding out hosts as well as attacks; memory across time windows; thresholds set by an alert budget.

## Scope and license

Defensive analysis of offline records only. It has no scanning, capture or exploitation function. Code: MIT.
