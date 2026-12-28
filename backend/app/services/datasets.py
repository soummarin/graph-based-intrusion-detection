"""Upload validation, cleaning and statistics for user datasets."""
import hashlib
from pathlib import Path

import pandas as pd
from fastapi import HTTPException, UploadFile

from graphguard.data import ingest, schema as S, splits

from ..core.config import get_settings


def folder(dataset_id: int) -> Path:
    p = get_settings().storage_dir / "datasets" / str(dataset_id)
    p.mkdir(parents=True, exist_ok=True)
    return p


async def store_upload(file: UploadFile, target: Path) -> tuple[str, int]:
    """Stream to disk with a hard size limit. The user's file name is never used as a path."""
    limit, size, digest = get_settings().max_upload_mb * 2**20, 0, hashlib.sha256()
    with open(target, "wb") as fh:
        while chunk := await file.read(1 << 20):
            size += len(chunk)
            if size > limit:
                fh.close()
                target.unlink()
                raise HTTPException(413, f"The file is larger than the {limit >> 20} MB limit.")
            if size == len(chunk) and b"\x00" in chunk[:4096]:
                fh.close()
                target.unlink()
                raise HTTPException(415, "This is a binary file. Upload a CSV of network flows.")
            digest.update(chunk)
            fh.write(chunk)
    if size == 0:
        target.unlink()
        raise HTTPException(422, "The file is empty.")
    return digest.hexdigest(), size


def validate_header(path: Path) -> dict:
    try:
        head = pd.read_csv(path, encoding="cp1252", nrows=50, skipinitialspace=True)
    except Exception as e:  # any parser failure means the upload is not a usable CSV
        return {"valid": False, "problem": f"The file could not be read as CSV: {str(e)[:200]}", "missing": []}
    r = ingest.validate_columns(head.columns)
    if not r["valid"]:
        r["problem"] = "Required columns are missing: " + ", ".join(r["missing"])
    return {k: r[k] for k in ("valid", "missing", "has_label", "problem") if k in r} | {"column_count": len(r["columns"])}


def process(dataset_id: int) -> dict:
    """Raw CSV -> cleaned parquet. Returns rows, stats and the cleaning log."""
    s, path = get_settings(), folder(dataset_id)
    raw = ingest.read_flows(path / "raw.csv", nrows=s.max_rows + 1)
    if len(raw) > s.max_rows:
        raise ValueError(f"More than {s.max_rows:,} rows. Split the file and upload the parts.")
    if raw.empty:
        raise ValueError("The file has a valid header but no flows.")
    df, log = ingest.clean_flows(raw, "upload")
    if df.empty:
        raise ValueError("No row has a usable timestamp, source and destination.")
    df["window"] = splits.assign_windows(df, s.window_seconds)
    df.drop(columns=["flow_id"], errors="ignore").to_parquet(path / "flows.parquet", index=False)
    per = df.groupby(df["timestamp"].dt.floor("min")).size()
    stats = {
        "cleaning": log, "windows": int(df["window"].nunique()), "sources": int(df["source_ip"].nunique()),
        "destinations": int(df["destination_ip"].nunique()), "start": str(df["timestamp"].min()), "end": str(df["timestamp"].max()),
        "protocols": {str(k): int(v) for k, v in df["protocol"].value_counts().items()},
        "labels": {k: int(v) for k, v in df[S.LABEL].value_counts().items()} if S.LABEL in df else {},
        "timeline": [{"t": str(k), "flows": int(v)} for k, v in per.items()],
        "top_ports": {str(k): int(v) for k, v in df["destination_port"].value_counts().head(10).items()},
    }
    return {"rows": len(df), "has_labels": S.LABEL in df, "stats": stats}


def load(dataset_id: int) -> pd.DataFrame:
    path = folder(dataset_id) / "flows.parquet"
    if not path.exists():
        raise HTTPException(409, "This dataset has not been preprocessed yet.")
    return pd.read_parquet(path)
