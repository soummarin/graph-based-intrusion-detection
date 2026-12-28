# API

Interactive documentation: `http://localhost:8000/api/docs`. All routes except `/api/health`, `/api/auth/setup` and `/api/auth/login` need `Authorization: Bearer <token>`. Routes marked *admin* need the administrator role.

| Method and path | Purpose |
|---|---|
| `GET /api/health` | database check |
| `GET`, `POST /api/auth/setup` | is setup needed; create the first administrator |
| `POST /api/auth/login` | form fields `username`, `password`; returns a token |
| `GET /api/auth/me`, `POST /api/auth/password` | current account; change password |
| `GET`, `POST /api/auth/users` | list and create accounts (*admin*) |
| `GET`, `POST /api/datasets` | list; upload a CSV (multipart `file`, `name`) |
| `GET`, `DELETE /api/datasets/{id}` | details and statistics; delete with its runs |
| `POST /api/datasets/{id}/preprocess` | queue cleaning |
| `GET /api/datasets/{id}/flows` | browse flows; `address`, `port`, `protocol`, `offset`, `limit` |
| `GET /api/models`, `GET /api/models/{id}` | registry; details and explanation methods |
| `POST /api/models`, `PATCH /api/models/{id}` | register a server folder; activate or deactivate (*admin*) |
| `GET`, `POST /api/runs`, `GET /api/runs/{id}` | detection runs; `{"dataset_id", "model_id", "threshold"?}` |
| `GET /api/runs/{id}/detections`, `.../detections.csv` | flagged flows; `triage`, `predicted_class`, `address` |
| `GET /api/runs/{id}/windows`, `.../graph`, `.../anomalies` | minutes; graph with statistics and patterns; structural anomalies |
| `GET /api/runs/{id}/explanations/{row}?method=` | `shap` (tabular), `graph` (GNN), `attention` (GAT) |
| `GET /api/stream/replay` | server-sent events; a **simulation** that replays a stored dataset |
| `GET /api/experiments`, `.../summary`, `POST .../import` | research results; import from disk (*admin*) |
| `GET /api/analytics/overview` | totals, trend, latest run |
| `GET`, `POST /api/reports`, `GET /api/reports/{id}/export?format=html\|json` | reports |
| `GET`, `PUT /api/settings`, `GET /api/audit` | settings (*admin* to change); audit log (*admin*) |

```bash
TOKEN=$(curl -s localhost:8000/api/auth/login -d username=you@example.com --data-urlencode "password=$PASSWORD" | python -c "import json,sys; print(json.load(sys.stdin)['access_token'])")
curl -s localhost:8000/api/datasets -H "Authorization: Bearer $TOKEN" -F name=Demo -F file=@datasets/demo/heldout_mixed_attacks.csv
```

Errors have the form `{"detail": "..."}`: 401 not signed in, 403 role, 404 unknown, 409 wrong state (for example a dataset that is not ready), 413 too large, 415 not a CSV, 422 invalid input, 429 too many attempts.

`score` is the raw model output that the threshold applies to. `probability` is the Platt-calibrated version for display.
