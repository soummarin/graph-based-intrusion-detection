import json
from collections import defaultdict

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select

from graphguard.models.bundle import DISPLAY

from ..core.config import get_settings
from ..models import entities as E
from ..repositories.repo import audit, get_or_404, set_setting, setting
from ..schemas.api import Activation, DetectionOut, ModelOut, RegisterModel, ReportRequest, SettingsUpdate
from ..services import inference as I
from ..services.reports import render_html
from .deps import Admin, CurrentUser, Db

router = APIRouter()


# ---------------------------------------------------------------- models
@router.get("/models", response_model=list[ModelOut], tags=["models"])
def models(_: CurrentUser, db: Db):
    return db.scalars(select(E.ModelRecord).order_by(E.ModelRecord.task, E.ModelRecord.name, E.ModelRecord.version.desc())).all()


@router.get("/models/{model_id}", tags=["models"])
def model(model_id: int, _: CurrentUser, db: Db) -> dict:
    m = get_or_404(db, E.ModelRecord, model_id)
    return {**ModelOut.model_validate(m).model_dump(mode="json"), "explanation_methods": I.methods_for(m.kind),
            "runs": db.scalar(select(func.count(E.DetectionRun.id)).where(E.DetectionRun.model_id == m.id))}


@router.post("/models", response_model=ModelOut, status_code=201, tags=["models"])
def register(body: RegisterModel, user: Admin, db: Db):
    """Register a directory already present under artifacts/. Uploading model files is deliberately not supported."""
    try:
        m = I.register(db, body.artifact)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    audit(db, user.id, "model_registered", f"model:{m.id}", artifact=body.artifact)
    db.commit()
    return m


@router.patch("/models/{model_id}", response_model=ModelOut, tags=["models"])
def activate(model_id: int, body: Activation, user: Admin, db: Db):
    m = get_or_404(db, E.ModelRecord, model_id)
    if body.active:
        I.bundle_for(m)   # refuse to activate a version whose files are gone or changed
    m.active = body.active
    audit(db, user.id, "model_activated" if body.active else "model_deactivated", f"model:{m.id}")
    db.commit()
    return m


# ---------------------------------------------------------------- experiments and analytics
def import_experiments(db) -> int:
    folder, n = get_settings().results_dir / "runs", 0
    known = {(e.task, e.protocol, e.model, e.seed): e for e in db.scalars(select(E.Experiment))}
    for f in sorted(folder.glob("*.json")):
        r = json.loads(f.read_text())
        key = (r["task"], r["protocol"], r["model"], r["seed"])
        row = known.get(key) or E.Experiment(task=key[0], protocol=key[1], model=key[2], seed=key[3])
        row.dataset_sha256, row.params = r["dataset_sha256"], r.get("params", {})
        row.result = {k: r[k] for k in ("test", "test_all_flows", "val", "family_recall", "train_seconds", "latency", "history",
                                        "attacker_split", "multiclass", "calibrated", "split") if k in r}
        db.add(row)
        n += 1
    db.commit()
    return n


@router.get("/experiments/summary", tags=["experiments"])
def summary(_: CurrentUser, db: Db) -> list[dict]:
    """Mean and range over seeds for each task, protocol and model."""
    groups = defaultdict(list)
    for e in db.scalars(select(E.Experiment).order_by(E.Experiment.id)):
        groups[e.task, e.protocol, e.model].append(e.result)
    out = []
    for (task, protocol, name), rs in groups.items():
        src = [r["multiclass"] if task == "multiclass" else r["test"] for r in rs]
        stat = lambda k: (lambda v: {"mean": sum(v) / len(v), "min": min(v), "max": max(v)} if v else None)([s[k] for s in src if s.get(k) is not None])
        out.append({"task": task, "protocol": protocol, "model": name, "display": DISPLAY.get(name, name), "seeds": len(rs),
                    **{k: stat(k) for k in ("macro_f1", "pr_auc", "recall", "precision", "fpr", "accuracy", "roc_auc")},
                    "train_seconds": sum(r["train_seconds"] for r in rs) / len(rs),
                    "ms_per_window": rs[0].get("latency", {}).get("ms_per_window"), "confusion": src[0]["confusion"], "classes": src[0].get("classes", ["Benign", "Malicious"]),
                    "history": rs[0].get("history", {}), "attacker_split": rs[0].get("attacker_split"), "family_recall": rs[0]["family_recall"],
                    "per_class": src[0].get("per_class")})
    return out


@router.get("/experiments", tags=["experiments"])
def experiments(_: CurrentUser, db: Db) -> list[dict]:
    return [{"id": e.id, "task": e.task, "protocol": e.protocol, "model": e.model, "display": DISPLAY.get(e.model, e.model), "seed": e.seed,
             "params": e.params, "split": e.result.get("split"), "macro_f1": (e.result.get("multiclass") or e.result["test"])["macro_f1"],
             "pr_auc": e.result["test"]["pr_auc"], "fpr": e.result["test"]["fpr"], "recall": e.result["test"]["recall"], "train_seconds": e.result["train_seconds"]}
            for e in db.scalars(select(E.Experiment).order_by(E.Experiment.task, E.Experiment.protocol, E.Experiment.model, E.Experiment.seed))]


@router.post("/experiments/import", tags=["experiments"])
def reimport(user: Admin, db: Db) -> dict:
    n = import_experiments(db)
    audit(db, user.id, "experiments_imported", count=n)
    db.commit()
    return {"imported": n}


@router.get("/analytics/overview", tags=["analytics"])
def overview(_: CurrentUser, db: Db) -> dict:
    runs = db.scalars(select(E.DetectionRun).where(E.DetectionRun.status == "completed").order_by(E.DetectionRun.id)).all()
    count = lambda c: db.scalar(select(func.count(c.id)))
    classes = defaultdict(int)
    for r in runs:
        for k, v in r.summary["classes"].items():
            classes[k] += v
    latest = runs[-1] if runs else None
    return {
        "datasets": count(E.Dataset), "models": db.scalar(select(func.count(E.ModelRecord.id)).where(E.ModelRecord.active)), "runs": len(runs),
        "experiments": count(E.Experiment), "flows_analysed": sum(r.summary["flows"] for r in runs), "malicious": sum(r.summary["malicious"] for r in runs),
        "anomalies": sum(r.summary["anomalies"] for r in runs), "classes": dict(classes),
        "trend": [{"run_id": r.id, "flows": r.summary["flows"], "malicious": r.summary["malicious"], "anomalies": r.summary["anomalies"], "at": r.created_at.isoformat()} for r in runs[-20:]],
        "latest": None if not latest else {"run_id": latest.id, "dataset": latest.provenance["dataset"], "model": latest.provenance["model"],
                                           **{k: latest.summary[k] for k in ("timeline", "top_sources", "top_targets", "malicious", "flows", "anomalies")}},
    }


# ---------------------------------------------------------------- reports
@router.get("/reports", tags=["reports"])
def reports(_: CurrentUser, db: Db) -> list[dict]:
    return [{"id": r.id, "run_id": r.run_id, "title": r.title, "created_at": r.created_at.isoformat()} for r in db.scalars(select(E.Report).order_by(E.Report.id.desc()))]


@router.post("/reports", status_code=201, tags=["reports"])
def create_report(body: ReportRequest, user: CurrentUser, db: Db) -> dict:
    run = get_or_404(db, E.DetectionRun, body.run_id)
    if run.status != "completed":
        raise HTTPException(409, "The detection run has not completed.")
    top = db.scalars(select(E.Detection).where(E.Detection.run_id == run.id).order_by(E.Detection.score.desc()).limit(50)).all()
    payload = {"run_id": run.id, "created_at": run.created_at.isoformat(timespec="minutes"), "provenance": run.provenance, "summary": run.summary,
               "detections": [DetectionOut.model_validate(d).model_dump(mode="json") for d in top]}
    rep = E.Report(run_id=run.id, title=body.title, user_id=user.id, payload=payload)
    db.add(rep)
    db.flush()
    audit(db, user.id, "report_created", f"report:{rep.id}")
    db.commit()
    return {"id": rep.id, "run_id": run.id, "title": rep.title, "created_at": rep.created_at.isoformat()}


@router.get("/reports/{report_id}/export", tags=["reports"])
def export_report(report_id: int, _: CurrentUser, db: Db, format: str = "html"):
    r = get_or_404(db, E.Report, report_id)
    if format == "json":
        return {"title": r.title, **r.payload}
    return HTMLResponse(render_html(r.title, r.payload), headers={"Content-Disposition": f"attachment; filename=graphguard_report_{r.id}.html",
                                                                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


# ---------------------------------------------------------------- settings and system
@router.get("/settings", tags=["system"])
def read_settings(_: CurrentUser, db: Db) -> dict:
    s = get_settings()
    return {"default_model_id": setting(db, "default_model_id"), "replay_seconds_per_window": setting(db, "replay_seconds_per_window", 1.0),
            "limits": {"max_upload_mb": s.max_upload_mb, "max_rows": s.max_rows, "max_flagged_records": s.max_flagged_records, "window_seconds": s.window_seconds}}


@router.put("/settings", tags=["system"])
def write_settings(body: SettingsUpdate, user: Admin, db: Db) -> dict:
    if body.default_model_id is not None:
        get_or_404(db, E.ModelRecord, body.default_model_id)
    changed = body.model_dump(exclude_none=True)
    for k, v in changed.items():
        set_setting(db, k, v)
    audit(db, user.id, "settings_changed", detail_keys=list(changed))
    db.commit()
    return read_settings(user, db)


@router.get("/audit", tags=["system"])
def audit_log(_: Admin, db: Db, limit: int = 100) -> list[dict]:
    q = select(E.AuditLog, E.User.email).outerjoin(E.User, E.User.id == E.AuditLog.user_id).order_by(E.AuditLog.id.desc()).limit(min(limit, 500))
    return [{"id": a.id, "at": a.created_at.isoformat(), "user": email, "action": a.action, "target": a.target, "detail": a.detail} for a, email in db.execute(q)]
