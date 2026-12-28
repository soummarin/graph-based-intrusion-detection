"""Relational schema: provenance, model versions, runs, detections, explanations, audit trail."""
from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from ..database.session import Base

Json = JSON().with_variant(JSONB(), "postgresql")


def now():
    return datetime.now(timezone.utc)


class Stamp:
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class User(Stamp, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="analyst")   # admin | analyst


class Dataset(Stamp, Base):
    __tablename__ = "datasets"
    __table_args__ = (UniqueConstraint("name", "version"),)
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[int] = mapped_column(default=1)
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(20), default="uploaded")  # uploaded|processing|ready|invalid
    rows: Mapped[int | None]
    has_labels: Mapped[bool] = mapped_column(Boolean, default=False)
    validation: Mapped[dict] = mapped_column(Json, default=dict)
    stats: Mapped[dict] = mapped_column(Json, default=dict)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))


class ModelRecord(Stamp, Base):
    __tablename__ = "models"
    __table_args__ = (UniqueConstraint("name", "version"),)
    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(default=1)
    kind: Mapped[str] = mapped_column(String(40))
    task: Mapped[str] = mapped_column(String(20))
    artifact: Mapped[str] = mapped_column(String(255))
    artifact_sha256: Mapped[str] = mapped_column(String(64))
    active: Mapped[bool] = mapped_column(default=True)
    meta: Mapped[dict] = mapped_column(Json, default=dict)


class DetectionRun(Stamp, Base):
    __tablename__ = "detection_runs"
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"))
    model_id: Mapped[int] = mapped_column(ForeignKey("models.id"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|completed|failed
    threshold: Mapped[float]
    provenance: Mapped[dict] = mapped_column(Json, default=dict)
    summary: Mapped[dict] = mapped_column(Json, default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Detection(Base):
    """Flagged flows (highest scores first, capped). The full per-flow output is stored as parquet."""
    __tablename__ = "detections"
    __table_args__ = (Index("ix_detections_run_score", "run_id", "score"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("detection_runs.id", ondelete="CASCADE"))
    row: Mapped[int]
    timestamp: Mapped[datetime] = mapped_column(DateTime)
    source_ip: Mapped[str] = mapped_column(String(64))
    destination_ip: Mapped[str] = mapped_column(String(64))
    destination_port: Mapped[int]
    protocol: Mapped[int]
    score: Mapped[float]
    probability: Mapped[float]
    predicted_class: Mapped[str] = mapped_column(String(40))
    triage: Mapped[str] = mapped_column(String(40))
    anomaly: Mapped[dict] = mapped_column(Json, default=dict)
    true_label: Mapped[str | None] = mapped_column(String(60))


class Explanation(Stamp, Base):
    __tablename__ = "explanations"
    __table_args__ = (UniqueConstraint("run_id", "row", "method"),)
    run_id: Mapped[int] = mapped_column(ForeignKey("detection_runs.id", ondelete="CASCADE"))
    row: Mapped[int]
    method: Mapped[str] = mapped_column(String(20))
    payload: Mapped[dict] = mapped_column(Json)


class Experiment(Stamp, Base):
    __tablename__ = "experiments"
    __table_args__ = (UniqueConstraint("task", "protocol", "model", "seed"),)
    task: Mapped[str] = mapped_column(String(20))
    protocol: Mapped[str] = mapped_column(String(40))
    model: Mapped[str] = mapped_column(String(40))
    seed: Mapped[int]
    dataset_sha256: Mapped[str] = mapped_column(String(64))
    params: Mapped[dict] = mapped_column(Json, default=dict)
    result: Mapped[dict] = mapped_column(Json, default=dict)


class Job(Stamp, Base):
    __tablename__ = "jobs"
    kind: Mapped[str] = mapped_column(String(30))
    target_id: Mapped[int]
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Report(Stamp, Base):
    __tablename__ = "reports"
    run_id: Mapped[int] = mapped_column(ForeignKey("detection_runs.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(200))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    payload: Mapped[dict] = mapped_column(Json)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[dict] = mapped_column(Json)


class AuditLog(Stamp, Base):
    __tablename__ = "audit_logs"
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(120), default="")
    detail: Mapped[dict] = mapped_column(Json, default=dict)
