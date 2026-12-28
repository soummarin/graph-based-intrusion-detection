# Project status

Last updated: 23 December 2026

## Milestones

| | Milestone | State | Evidence |
|---|---|---|---|
| 1 | Audit and architecture | done | `docs/ARCHITECTURE.md` |
| 2 | Dataset and preprocessing | done for 3 of 8 files | hashes verified, leakage checks pass |
| 3 | Graph construction | done | tests, notebook 03 |
| 4-5 | Baselines and GNNs | done | 150 binary and 27 multiclass runs |
| 6 | Explainability and anomaly detection | done | notebooks 07 and 08 |
| 7 | Ten notebooks | done | all executed, no errors |
| 8-9 | Backend and frontend | done | API and browser tests |
| 10 | Integration | done | ten-step browser workflow passes |
| 11 | Deployment files | **written, not run** | Docker Hub was unreachable; the CI workflow has not run on GitHub |
| 12 | Final audit | done | clean-copy reproduction below |

## Test results

| Suite | Result |
|---|---|
| Python: data, graph, models, explanations, API on PostgreSQL 16 | 97 passed, 1 expected failure |
| Frontend components (Vitest) | 11 passed |
| Browser workflow (Playwright, Chrome) | 1 passed: upload, preprocess, detect with 3 models, graph, 3 explanation types, comparison, registry, replay, report, 390 px width |
| Alembic | upgrade, downgrade and `check` pass |
| Clean copy | download, data build (identical hash), `npm ci`, build and tests pass; 3 runs repeated: XGBoost and Random Forest identical, GAT PR-AUC 0.994 and 0.997 |

The expected failure documents that XGBoost with graph features misses most attacks in the demo file.

## Environment

Linux, 2 CPU cores, 7 GB RAM, no GPU, Python 3.12, Node 22. GPU code paths exist but were not exercised.

## Known issues

See `docs/LIMITATIONS.md`. PyTorch is limited to versions below 2.10, because PyTorch Geometric 2.8 uses a function that recent PyTorch versions removed.

## Next actions

1. Download `GeneratedLabelledFlows.zip` from UNB, place all eight files in `datasets/raw/cicids2017`, run `python scripts/prepare_data.py`, then `python scripts/run_experiments.py --config full --force`. Rerun the notebooks and revise their conclusions: the text describes the three-file study.
2. Run `docker compose up --build` once and fix anything that appears.
3. Push to GitHub and check the CI workflow.
4. Add a second dataset to test transfer to another network.
