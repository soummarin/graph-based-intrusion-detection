import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import select

from ..core.config import get_settings
from ..core.security import limiter
from ..models.entities import Dataset, DetectionRun
from ..repositories.repo import audit, enqueue, get_or_404, next_version
from ..schemas.api import DatasetOut
from ..services import datasets as D
from ..services.inference import run_folder
from .deps import CurrentUser, Db

router = APIRouter(prefix="/datasets", tags=["datasets"])


@router.get("", response_model=list[DatasetOut])
def list_datasets(_: CurrentUser, db: Db):
    return db.scalars(select(Dataset).order_by(Dataset.id.desc())).all()


@router.post("", response_model=DatasetOut, status_code=201)
async def upload(user: CurrentUser, db: Db, file: UploadFile = File(...), name: str = Form(..., min_length=1, max_length=200)):
    """Store a CSV and validate its columns. Uploading the same name again creates a new version."""
    limiter.check(f"upload:{user.id}", 20)
    if not (file.filename or "").lower().endswith(".csv"):
        raise HTTPException(415, "Upload a .csv file.")
    root = get_settings().storage_dir
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        path = Path(tmp) / "raw.csv"
        digest, size = await D.store_upload(file, path)
        report = D.validate_header(path)
        ds = Dataset(name=name.strip(), version=next_version(db, Dataset, name.strip()), filename=file.filename[:255], sha256=digest,
                     size_bytes=size, owner_id=user.id, validation=report, has_labels=report.get("has_label", False),
                     status="uploaded" if report["valid"] else "invalid")
        db.add(ds)
        db.flush()
        shutil.move(path, D.folder(ds.id) / "raw.csv")
    audit(db, user.id, "dataset_uploaded", f"dataset:{ds.id}", sha256=digest)
    db.commit()
    return ds


@router.get("/{dataset_id}", response_model=DatasetOut)
def get_dataset(dataset_id: int, _: CurrentUser, db: Db):
    return get_or_404(db, Dataset, dataset_id)


@router.post("/{dataset_id}/preprocess", response_model=DatasetOut, status_code=202)
def preprocess(dataset_id: int, user: CurrentUser, db: Db):
    ds = get_or_404(db, Dataset, dataset_id)
    if ds.status not in ("uploaded", "ready"):
        raise HTTPException(409, f"This dataset is {ds.status} and cannot be preprocessed.")
    ds.status = "processing"
    enqueue(db, "preprocess", ds.id)
    audit(db, user.id, "dataset_preprocess", f"dataset:{ds.id}")
    db.commit()
    return ds


@router.get("/{dataset_id}/flows")
def flows(dataset_id: int, _: CurrentUser, db: Db, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
          address: str | None = Query(None, max_length=64), port: int | None = None, protocol: int | None = None) -> dict:
    """Inspect cleaned flows with filters."""
    get_or_404(db, Dataset, dataset_id)
    df = D.load(dataset_id)
    df.insert(0, "row", range(len(df)))
    if address:
        df = df[(df["source_ip"] == address) | (df["destination_ip"] == address)]
    if port is not None:
        df = df[df["destination_port"] == port]
    if protocol is not None:
        df = df[df["protocol"] == protocol]
    cols = ["row", "timestamp", "source_ip", "destination_ip", "destination_port", "protocol", "flow_duration", "total_fwd_packets",
            "total_backward_packets", "total_length_of_fwd_packets", "total_length_of_bwd_packets", "label"]
    page = df[[c for c in cols if c in df]].iloc[offset:offset + limit]
    return {"total": len(df), "items": page.assign(timestamp=page["timestamp"].astype(str)).to_dict("records")}


@router.delete("/{dataset_id}", status_code=204)
def delete(dataset_id: int, user: CurrentUser, db: Db):
    ds = get_or_404(db, Dataset, dataset_id)
    if ds.owner_id != user.id and user.role != "admin":
        raise HTTPException(403, "Only the owner or an administrator can delete a dataset.")
    if ds.status == "processing":
        raise HTTPException(409, "Wait for preprocessing to finish.")
    runs = db.scalars(select(DetectionRun).where(DetectionRun.dataset_id == ds.id)).all()
    if any(r.status in ("queued", "running") for r in runs):
        raise HTTPException(409, "A detection run is still using this dataset.")
    for r in runs:
        run_folder(r.id).unlink(missing_ok=True)
    db.delete(ds)
    audit(db, user.id, "dataset_deleted", f"dataset:{dataset_id}", name=ds.name)
    db.commit()
    shutil.rmtree(D.folder(dataset_id), ignore_errors=True)
