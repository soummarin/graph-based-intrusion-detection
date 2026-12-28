"""Build and load the processed dataset."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from .. import config
from . import ingest, splits

PARQUET = "cicids2017.parquet"


def build(cfg: dict, verify: bool = True) -> dict:
    """Raw CSVs -> one cleaned parquet plus a provenance manifest."""
    known = json.loads((config.ROOT / "configs" / "dataset_manifest.json").read_text())["files"]
    files = sorted(config.RAW.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files in {config.RAW}. Run scripts/download_data.py.")
    frames, manifest = [], {"files": {}, "window_seconds": cfg["window_seconds"]}
    for path in files:
        digest = ingest.sha256(path)
        entry = known.get(path.name, {})
        ok = digest in entry.get("accepted_sha256", {})
        if verify and not ok:
            raise ValueError(f"{path.name}: unrecognised SHA-256 {digest}. Use --no-verify for a custom file.")
        capture = path.name.split(".")[0]
        df, log = ingest.clean_flows(ingest.read_flows(path), capture)
        manifest["files"][path.name] = {"sha256": digest, "verified": ok, **log}
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    df["window"] = splits.assign_windows(df, cfg["window_seconds"])
    df["dup_group"] = ingest.duplicate_groups(df, ingest.feature_columns(df), cfg["duplicate_digits"])
    df["flow_uid"] = np.arange(len(df), dtype="int64")
    config.PROCESSED.mkdir(parents=True, exist_ok=True)
    df.drop(columns=["flow_id"]).to_parquet(config.PROCESSED / PARQUET, index=False)
    manifest["rows"], manifest["labels"] = len(df), df["label"].value_counts().to_dict()
    manifest["processed_sha256"] = ingest.sha256(config.PROCESSED / PARQUET)
    (config.PROCESSED / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def load(columns=None) -> pd.DataFrame:
    path = config.PROCESSED / PARQUET
    if not path.exists():
        raise FileNotFoundError("Processed data not found. Run: python scripts/prepare_data.py")
    return pd.read_parquet(path, columns=columns)


def manifest() -> dict:
    return json.loads((config.PROCESSED / "manifest.json").read_text())
