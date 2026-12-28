import csv
import io
import json

import numpy as np
from fastapi import APIRouter, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select

from graphguard.graph import analysis
from graphguard.graph.builder import build_graph

from ..models.entities import Dataset, Detection, DetectionRun, ModelRecord
from ..repositories.repo import audit, enqueue, get_or_404, runs_with_names, setting
from ..schemas.api import DetectionOut, RunOut, RunRequest
from ..services import datasets as D
from ..services import inference as I
from .deps import CurrentUser, Db

router = APIRouter(tags=["detection"])


def _active(db, model_id) -> ModelRecord:
    m = get_or_404(db, ModelRecord, model_id)
    if not m.active:
        raise HTTPException(409, f"{m.name} v{m.version} is not active.")
    return m


@router.post("/runs", response_model=RunOut, status_code=202)
def create_run(body: RunRequest, user: CurrentUser, db: Db):
    ds, model = get_or_404(db, Dataset, body.dataset_id), _active(db, body.model_id)
    if ds.status != "ready":
        raise HTTPException(409, "Preprocess the dataset before running detection.")
    run = DetectionRun(dataset_id=ds.id, model_id=model.id, user_id=user.id, threshold=body.threshold or model.meta["threshold"],
                       provenance={"dataset": f"{ds.name} v{ds.version}", "dataset_sha256": ds.sha256, "model": f"{model.name} v{model.version}",
                                   "model_sha256": model.artifact_sha256, "preprocessor_sha256": model.meta["sha256"]["preprocessor.json"],
                                   "training_dataset_sha256": model.meta.get("dataset_sha256"), "threshold": body.threshold or model.meta["threshold"]})
    db.add(run)
    db.flush()
    enqueue(db, "detect", run.id)
    audit(db, user.id, "run_created", f"run:{run.id}")
    db.commit()
    return run


@router.get("/runs", response_model=list[RunOut])
def list_runs(_: CurrentUser, db: Db):
    return list(runs_with_names(db))


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: int, _: CurrentUser, db: Db):
    run = get_or_404(db, DetectionRun, run_id)
    ds, m = db.get(Dataset, run.dataset_id), db.get(ModelRecord, run.model_id)
    run.dataset_name, run.model_name = f"{ds.name} v{ds.version}", m.name
    return run


@router.get("/runs/{run_id}/detections")
def detections(run_id: int, _: CurrentUser, db: Db, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
               triage: str | None = None, predicted_class: str | None = None, address: str | None = Query(None, max_length=64)) -> dict:
    get_or_404(db, DetectionRun, run_id)
    q = select(Detection).where(Detection.run_id == run_id)
    if triage:
        q = q.where(Detection.triage == triage)
    if predicted_class:
        q = q.where(Detection.predicted_class == predicted_class)
    if address:
        q = q.where((Detection.source_ip == address) | (Detection.destination_ip == address))
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    items = db.scalars(q.order_by(Detection.score.desc(), Detection.id).offset(offset).limit(limit)).all()
    return {"total": total, "items": [DetectionOut.model_validate(d) for d in items]}


@router.get("/runs/{run_id}/detections.csv")
def export_csv(run_id: int, user: CurrentUser, db: Db):
    get_or_404(db, DetectionRun, run_id)
    cols = ["row", "timestamp", "source_ip", "destination_ip", "destination_port", "protocol", "score", "probability", "predicted_class", "triage", "true_label"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v   # stop spreadsheet formula injection
    for d in db.scalars(select(Detection).where(Detection.run_id == run_id).order_by(Detection.score.desc())):
        w.writerow([safe(getattr(d, c)) for c in cols])
    audit(db, user.id, "run_exported", f"run:{run_id}")
    db.commit()
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=run_{run_id}_detections.csv"})


@router.get("/runs/{run_id}/windows")
def windows(run_id: int, _: CurrentUser, db: Db) -> list[dict]:
    _r, out = I.load_run(db, run_id)
    g = out.assign(bad=out["predicted_class"] != "Benign").groupby("window").agg(t=("timestamp", "min"), flows=("bad", "size"), malicious=("bad", "sum"), anomalies=("anomaly", "sum"))
    return [{"window": int(i), "t": str(r.t), "flows": int(r.flows), "malicious": int(r.malicious), "anomalies": int(r.anomalies)} for i, r in g.sort_values("t").iterrows()]


@router.get("/runs/{run_id}/graph")
def graph(run_id: int, _: CurrentUser, db: Db, window: int | None = None, address: str | None = Query(None, max_length=64),
          limit: int = Query(150, ge=10, le=600)) -> dict:
    _r, out = I.load_run(db, run_id)
    return I.graph_view(out, window, address, limit)


@router.get("/runs/{run_id}/anomalies")
def anomalies(run_id: int, _: CurrentUser, db: Db) -> dict:
    """Node-level structural anomalies and how the unsupervised view agrees with the classifier."""
    run, out = I.load_run(db, run_id)
    df, eng = D.load(run.dataset_id), I.anomaly_engine()
    g = build_graph(df)
    score = eng.structure.node_score(g)
    t = df.groupby("window")["timestamp"].min()
    nodes = [{"address": str(g.node_address[n]), "window": int(g.node_window[n]), "t": str(t[g.node_window[n]]), "score": float(score[n]),
              "reasons": eng.structure.reasons(g, n)} for n in np.argsort(-score)[:40] if score[n] > 1]
    bad, an = out["predicted_class"] != "Benign", out["anomaly"]
    det = {k: float((out[f"anomaly_{k}"] >= 1).mean()) for k in ("isolation_forest", "statistical", "graph_structure")}
    return {"nodes": nodes, "detector_alert_rate": det,
            "agreement": {"both": int((bad & an).sum()), "classifier_only": int((bad & ~an).sum()), "anomaly_only": int((~bad & an).sum()), "neither": int((~bad & ~an).sum())},
            "patterns": analysis.suspicious_patterns(analysis.to_networkx(df))[:25]}


@router.get("/runs/{run_id}/explanations/{row}")
def explanation(run_id: int, row: int, _: CurrentUser, db: Db, method: str = Query(pattern="^(shap|graph|attention)$")) -> dict:
    return I.explain(db, run_id, row, method)


@router.get("/stream/replay")
async def replay(user: CurrentUser, db: Db, dataset_id: int, model_id: int, speed: float | None = Query(None, ge=0.05, le=10)):
    """SIMULATION: replays a stored dataset window by window and classifies each window as it is emitted."""
    ds, model = get_or_404(db, Dataset, dataset_id), _active(db, model_id)
    if ds.status != "ready":
        raise HTTPException(409, "Preprocess the dataset before replaying it.")
    df, bundle = D.load(ds.id), I.bundle_for(model)
    wait, thr = speed or setting(db, "replay_seconds_per_window", 1.0), model.meta["threshold"]
    order = df.groupby("window")["timestamp"].min().sort_values()
    audit(db, user.id, "replay_started", f"dataset:{ds.id}")
    db.commit()
    db.close()

    async def events():
        import asyncio
        import time
        yield f"event: start\ndata: {json.dumps({'simulation': True, 'dataset': ds.name, 'model': model.name, 'windows': len(order)})}\n\n"
        for i, (w, t) in enumerate(order.items()):
            t0 = time.perf_counter()
            out = await run_in_threadpool(I.predict, bundle, df[df["window"] == w].reset_index(drop=True), thr)
            ms = (time.perf_counter() - t0) * 1000
            bad = out[out["predicted_class"] != "Benign"].nlargest(5, "score")
            yield "event: window\ndata: " + json.dumps({
                "index": i + 1, "t": str(t), "flows": len(out), "malicious": int((out["predicted_class"] != "Benign").sum()),
                "anomalies": int(out["anomaly"].sum()), "inference_ms": round(ms, 1),
                "alerts": [{"source": r.source_ip, "destination": r.destination_ip, "port": int(r.destination_port), "class": r.predicted_class,
                            "probability": float(r.probability)} for r in bad.itertuples()]}) + "\n\n"
            await asyncio.sleep(wait)
        yield "event: end\ndata: {}\n\n"

    return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
