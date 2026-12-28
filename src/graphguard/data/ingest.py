"""CSV ingestion, schema validation and deterministic (stateless) cleaning.

Nothing in this module learns from the data, so it is safe to run before splitting.
Anything that is *fitted* lives in ``preprocess.py`` and only ever sees training rows.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

from . import schema as S


class SchemaError(ValueError):
    pass


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def validate_columns(columns) -> dict:
    cols = [S.normalise_column(c) for c in columns]
    missing = [c for c in S.REQUIRED if c not in cols]
    return {"valid": not missing, "missing": missing, "columns": cols, "has_label": S.LABEL in cols}


def parse_timestamps(raw: pd.Series) -> pd.Series:
    """Parse day-first timestamps and restore the lost AM/PM marker.

    CIC-IDS2017 was captured 09:00-17:00 but its CSVs print the afternoon as 1:00-5:00.
    Hours 1-7 are therefore afternoon hours. ISO timestamps are parsed unchanged.
    """
    text = raw.astype(str).str.strip()
    if text.str.match(r"^\d{4}-").all():
        return pd.to_datetime(text, errors="coerce", format="mixed")
    ts = pd.to_datetime(text, errors="coerce", dayfirst=True, format="mixed")
    afternoon = ts.dt.hour.between(1, 7)
    return ts + pd.to_timedelta(np.where(afternoon, 12, 0), unit="h")


def read_flows(path: Path, nrows: int | None = None) -> pd.DataFrame:
    """Read one CSV. cp1252 is required: UTF-8 readers corrupt the web-attack labels."""
    df = pd.read_csv(path, encoding="cp1252", skipinitialspace=True, low_memory=False, nrows=nrows)
    report = validate_columns(df.columns)
    if not report["valid"]:
        raise SchemaError(f"Missing required columns: {', '.join(report['missing'])}")
    df.columns = report["columns"]
    return df.dropna(how="all").reset_index(drop=True)


def clean_flows(df: pd.DataFrame, capture: str) -> tuple[pd.DataFrame, dict]:
    """Stateless cleaning. Returns the cleaned frame and a log of every row affected."""
    log = {"rows_in": len(df)}
    df = df.copy()
    if S.LABEL in df:
        df[S.LABEL] = df[S.LABEL].map(S.normalise_label)
        unknown = sorted(set(df[S.LABEL]) - set(S.TAXONOMY))
        if unknown:
            raise SchemaError(f"Unknown labels: {unknown[:5]}. Add them to TAXONOMY first.")
        df["family"] = df[S.LABEL].map(S.TAXONOMY)
        df["y"] = (df["family"] != "Benign").astype("int8")
    before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    log["exact_duplicate_rows_removed"] = before - len(df)

    df[S.TS] = parse_timestamps(df[S.TS])
    bad = df[S.TS].isna() | df[S.SRC].isna() | df[S.DST].isna()
    log["rows_without_time_or_endpoint_removed"] = int(bad.sum())
    df = df[~bad].reset_index(drop=True)

    meta = {*S.IDENTIFIERS, S.LABEL, "family", "y"}
    num = [c for c in df.columns if c not in meta]
    values = df[num].apply(pd.to_numeric, errors="coerce").astype("float64")
    inf = np.isinf(values.to_numpy())
    log["infinite_values"], log["missing_values"] = int(inf.sum()), int(values.isna().sum().sum())
    values = values.mask(inf)
    # A zero-duration flow has no defined rate; report it as rate 0 rather than imputing a typical rate.
    for col in ("flow_bytes_s", "flow_packets_s"):
        if col in values:
            values[col] = values[col].fillna(0.0)
    # Negative times are a CICFlowMeter packet-ordering fault. -1 in init_win_* means "no window seen": keep it.
    timing = [c for c in num if "iat" in c or c in ("flow_duration", "flow_bytes_s", "flow_packets_s")]
    neg = values[timing] < 0
    log["negative_timing_values_set_to_zero"] = int(neg.to_numpy().sum())
    values[timing] = values[timing].mask(neg, 0.0)

    ports = pd.to_numeric(df[S.DPORT], errors="coerce").fillna(-1)
    out = df[[c for c in df.columns if c in meta]].copy()
    for col in (S.SPORT, S.DPORT):
        if col in out:
            out[col] = pd.to_numeric(out[col], errors="coerce").fillna(-1).astype("int32")
    out = pd.concat([out, values.astype("float32")], axis=1)
    out["protocol"] = values["protocol"].fillna(0).astype("int16")
    out["port_class"] = np.select([ports < 1024, ports < 49152], [0, 1], 2).astype("int8")
    out["capture"] = capture
    out = out.sort_values(S.TS, kind="stable").reset_index(drop=True)
    log["rows_out"] = len(out)
    return out, log


def feature_columns(df: pd.DataFrame) -> list[str]:
    drop = {*S.EXCLUDED, *S.CATEGORICAL, S.LABEL, "family", "y", "capture", "window", "dup_group", "flow_uid"}
    return [c for c in df.columns if c not in drop and pd.api.types.is_numeric_dtype(df[c])]


def duplicate_groups(df: pd.DataFrame, columns: list[str], digits: int = 2) -> np.ndarray:
    """Hash each feature vector rounded to ``digits`` significant figures.

    Equal hashes mark near-identical records. They are used to keep copies out of evaluation.
    """
    x = np.nan_to_num(df[columns].to_numpy("float64"), nan=0.0)
    with np.errstate(divide="ignore"):
        exp = np.where(x == 0, 0, np.floor(np.log10(np.abs(np.where(x == 0, 1, x)))) - (digits - 1))
    scaled = np.round(x / 10.0**exp)
    frame = pd.DataFrame(np.hstack([scaled, exp]).astype("int64"))
    frame["p"] = df["protocol"].to_numpy()
    return pd.util.hash_pandas_object(frame, index=False).to_numpy()
