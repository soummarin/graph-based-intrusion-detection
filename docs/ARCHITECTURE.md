# Architecture

A modular monolith: one Python research package, one API that imports it, one web client, one database. There is no message broker or microservice, because one PostgreSQL table is enough as a job queue at this scale.

```mermaid
flowchart LR
  subgraph Research
    RAW[Raw CSV files] --> PREP[prepare_data.py] --> PQ[(Parquet + manifest)]
    PQ --> EXP[run_experiments.py] --> RUNS[results/runs/*.json]
    EXP --> ART[artifacts/*]
    PQ --> NB[Notebooks 00-09]
    RUNS --> NB
  end
  subgraph Application
    WEB[React client] <-->|JSON, SSE| API[FastAPI]
    API <--> DB[(PostgreSQL)]
    API --> JOBS[jobs table] --> W[Worker]
    W --> FS[(storage/: CSV, parquet)]
  end
  LIB[src/graphguard] --- EXP
  LIB --- NB
  LIB --- API
  LIB --- W
  ART --> API
  RUNS --> API
```

## Where things are

| Path | Contents |
|---|---|
| `src/graphguard/data` | schema, taxonomy, ingestion, cleaning, splits, leakage checks, fitted preprocessing |
| `src/graphguard/graph` | graph construction, NetworkX analysis |
| `src/graphguard/models` | GCN, GraphSAGE, GAT, MLP, and `Bundle` (a model plus everything needed to serve it) |
| `src/graphguard/training` | training loops, one experiment runner |
| `src/graphguard/evaluation` | metrics, result tables, figures |
| `src/graphguard/explainability`, `anomaly` | SHAP, GNNExplainer objective, attention; three unsupervised detectors |
| `backend/app` | `api` routes, `services` logic, `repositories` queries, `models` tables, `workers` jobs, `core` settings and security |
| `frontend/src` | `pages` (13), `components`, `lib` (typed API client) |

The suggested `backend/app/ml`, `graph`, `explainability` and `anomaly` folders do not exist on purpose. The API calls the research package directly, so a served score is produced by the same code that produced the published results. `backend/tests/test_api.py::test_api_scores_equal_the_research_code` checks this.

## One detection run

```mermaid
sequenceDiagram
  participant U as User
  participant A as API
  participant D as PostgreSQL
  participant W as Worker
  U->>A: POST /api/datasets (CSV)
  A->>A: size limit, SHA-256, column check
  U->>A: POST /api/datasets/{id}/preprocess
  A->>D: job "preprocess"
  W->>D: claim job (FOR UPDATE SKIP LOCKED)
  W->>W: clean, assign minutes, write parquet
  U->>A: POST /api/runs {dataset, model}
  A->>D: run with provenance, job "detect"
  W->>W: verify model hash, build graphs, classify, score anomalies
  W->>D: summary and flagged flows
  U->>A: GET /api/runs/{id}/explanations/{row}
  A->>A: explain within the flow's own minute, store the result
```

## Tables

`users`, `datasets` (version, SHA-256, validation, statistics), `models` (version, artifact hash, metadata), `detection_runs` (hashes of data, model and preprocessor, threshold, summary), `detections` (flagged flows), `explanations`, `experiments`, `jobs`, `reports`, `settings`, `audit_logs`.

At most `GG_MAX_FLAGGED_RECORDS` (5,000) flagged flows per run are stored in PostgreSQL, highest scores first. The complete per-flow output is `storage/runs/<id>.parquet`.

## Security decisions

* **No pickle.** Neural networks use safetensors, XGBoost its own binary format, scikit-learn models `skops` with an explicit list of allowed types. Every artifact is checked against a recorded SHA-256 before it is loaded.
* **No model upload.** Only folders already on the server can be registered.
* **Passwords** are hashed with scrypt. Tokens are signed, expire after 8 hours and are kept in `sessionStorage`. The first account created becomes the administrator, so there are no default credentials.
* **Uploads** are streamed with a size limit, checked for binary content, and stored under a generated path. The client's file name is only displayed.
* **Exports** escape HTML and neutralise spreadsheet formulas, because addresses come from uploaded files.
* **Rate limits** on sign-in, setup, password change and upload are per process. Put a shared limiter in front if you run several API processes.
* Set up the first account before exposing the port. Terminate TLS in a reverse proxy; the compose file binds to localhost only.

The project is defensive. It reads offline records and has no scanning, exploitation or capture function.
