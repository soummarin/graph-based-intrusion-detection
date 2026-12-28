from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Credentials(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=255)
    password: str = Field(min_length=10, max_length=200)


class NewUser(Credentials):
    role: Literal["admin", "analyst"] = "analyst"


class PasswordChange(BaseModel):
    current: str
    new: str = Field(min_length=10, max_length=200)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class UserOut(Orm):
    id: int
    email: str
    role: str
    created_at: datetime


class DatasetOut(Orm):
    id: int
    name: str
    version: int
    filename: str
    sha256: str
    size_bytes: int
    status: str
    rows: int | None
    has_labels: bool
    validation: dict
    stats: dict
    created_at: datetime


class ModelOut(Orm):
    id: int
    name: str
    version: int
    kind: str
    task: str
    artifact: str
    artifact_sha256: str
    active: bool
    meta: dict
    created_at: datetime


class RunRequest(BaseModel):
    dataset_id: int
    model_id: int
    threshold: float | None = Field(None, gt=0, lt=1)


class RunOut(Orm):
    id: int
    dataset_id: int
    model_id: int
    status: str
    threshold: float
    provenance: dict
    summary: dict
    error: str | None
    created_at: datetime
    finished_at: datetime | None
    dataset_name: str | None = None
    model_name: str | None = None


class DetectionOut(Orm):
    row: int
    timestamp: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: int
    score: float
    probability: float
    predicted_class: str
    triage: str
    anomaly: dict
    true_label: str | None


class Activation(BaseModel):
    active: bool


class RegisterModel(BaseModel):
    artifact: str = Field(pattern=r"^[A-Za-z0-9_\-]+$", max_length=100)


class ReportRequest(BaseModel):
    run_id: int
    title: str = Field(min_length=1, max_length=200)


class SettingsUpdate(BaseModel):
    default_model_id: int | None = None
    replay_seconds_per_window: float | None = Field(None, ge=0.05, le=10)
