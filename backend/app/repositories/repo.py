"""Shared database queries."""
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import entities as E


def get_or_404(db: Session, cls, id_: int):
    obj = db.get(cls, id_)
    if obj is None:
        raise HTTPException(404, f"{cls.__name__} {id_} does not exist")
    return obj


def next_version(db: Session, cls, name: str) -> int:
    return (db.scalar(select(func.max(cls.version)).where(cls.name == name)) or 0) + 1


def audit(db: Session, user_id: int | None, action: str, target: str = "", **detail):
    db.add(E.AuditLog(user_id=user_id, action=action, target=target, detail=detail))


def enqueue(db: Session, kind: str, target_id: int):
    db.add(E.Job(kind=kind, target_id=target_id))


def runs_with_names(db: Session, limit: int = 100):
    q = (select(E.DetectionRun, E.Dataset.name, E.Dataset.version, E.ModelRecord.name)
         .join(E.Dataset, E.Dataset.id == E.DetectionRun.dataset_id)
         .join(E.ModelRecord, E.ModelRecord.id == E.DetectionRun.model_id)
         .order_by(E.DetectionRun.id.desc()).limit(limit))
    for run, dname, dver, mname in db.execute(q):
        run.dataset_name, run.model_name = f"{dname} v{dver}", mname
        yield run


def setting(db: Session, key: str, default=None):
    row = db.get(E.Setting, key)
    return row.value["v"] if row else default


def set_setting(db: Session, key: str, value):
    db.merge(E.Setting(key=key, value={"v": value}))
