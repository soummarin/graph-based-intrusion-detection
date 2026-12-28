"""Database-backed job queue. Runs inside the API by default, or as: python -m backend.app.workers.jobs"""
import logging
import threading
import time

from fastapi import HTTPException
from sqlalchemy import select, update

from ..database.session import new_session
from ..models import entities as E
from ..services import datasets as D
from ..services import inference

log = logging.getLogger("graphguard.worker")


def claim(db):
    q = select(E.Job).where(E.Job.status == "queued").order_by(E.Job.id).limit(1).with_for_update(skip_locked=True)
    job = db.scalar(q)
    if job:
        job.status, job.started_at = "running", E.now()
        db.commit()
    return job


def _preprocess(db, job):
    ds = db.get(E.Dataset, job.target_id)
    ds.status = "processing"
    db.commit()
    r = D.process(ds.id)
    ds.rows, ds.has_labels, ds.stats, ds.status = r["rows"], r["has_labels"], r["stats"], "ready"


def _detect(db, job):
    run = db.get(E.DetectionRun, job.target_id)
    run.status = "running"
    db.commit()
    inference.execute_run(db, run)
    run.status, run.finished_at = "completed", E.now()


HANDLERS = {"preprocess": _preprocess, "detect": _detect}


def process_one() -> bool:
    with new_session() as db:
        job = claim(db)
        if not job:
            return False
        try:
            HANDLERS[job.kind](db, job)
            job.status = "completed"
        except Exception as e:  # a failed job must be recorded, never kill the worker
            db.rollback()
            log.exception("job %s failed", job.id)
            msg = str(e.detail if isinstance(e, HTTPException) else e)[:1000]
            job.status, job.error = "failed", msg
            if job.kind == "preprocess":
                ds = db.get(E.Dataset, job.target_id)
                ds.status, ds.validation = "invalid", {**ds.validation, "valid": False, "problem": msg}
            else:
                run = db.get(E.DetectionRun, job.target_id)
                run.status, run.error, run.finished_at = "failed", msg, E.now()
        job.finished_at = E.now()
        db.commit()
        return True


def recover():
    """Jobs left 'running' by a crash go back to the queue. Call only when no other worker is alive."""
    with new_session() as db:
        db.execute(update(E.Job).where(E.Job.status == "running").values(status="queued"))
        db.commit()


def loop(stop: threading.Event):
    while not stop.is_set():
        try:
            if not process_one():
                stop.wait(0.5)
        except Exception:
            log.exception("worker loop error")
            stop.wait(3)


if __name__ == "__main__":
    logging.basicConfig(level="INFO")
    recover()
    loop(threading.Event())
    time.sleep(0)
