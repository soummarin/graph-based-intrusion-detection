import numpy as np
import pandas as pd
import pytest

from graphguard.data import dataset, ingest, splits
from graphguard import config


def make_raw(n=600, seed=0):
    """Tiny artificial table for unit tests of code paths only. Never used for any reported result."""
    r = np.random.default_rng(seed)
    bad = np.arange(n) % 4 == 0
    minute = r.integers(0, 40, n)
    df = pd.DataFrame({
        "Flow ID": np.arange(n), " Source IP": np.where(bad, "10.0.0.99", "10.0.0." + pd.Series(r.integers(1, 20, n)).astype(str)),
        " Source Port": r.integers(1024, 65000, n), " Destination IP": np.where(bad, "10.0.1.1", "10.0.1." + pd.Series(r.integers(1, 9, n)).astype(str)),
        " Destination Port": np.where(bad, 80, r.choice([53, 443, 60000], n)), " Protocol": r.choice([6, 17], n),
        " Timestamp": [f"7/7/2017 {1 + m // 60}:{m % 60:02d}" for m in minute], " Flow Duration": r.integers(1, 10**6, n),
        " Total Fwd Packets": r.integers(1, 50, n) + bad * 200, " Total Backward Packets": r.integers(0, 50, n),
        "Total Length of Fwd Packets": r.integers(0, 9000, n), " Total Length of Bwd Packets": r.integers(0, 9000, n),
        "Flow Bytes/s": r.random(n) * 1e5, " Flow Packets/s": r.random(n) * 1e3, " Flow IAT Mean": r.random(n) * 1e4,
        " constant": 1.0, " Label": np.where(bad, np.where(np.arange(n) % 8 == 0, "DDoS", "PortScan"), "BENIGN")})
    df.loc[3, "Flow Bytes/s"], df.loc[5, "Flow Bytes/s"] = np.inf, np.nan
    return df


@pytest.fixture
def raw_csv(tmp_path):
    p = tmp_path / "cap.csv"
    make_raw().to_csv(p, index=False)
    return p


@pytest.fixture
def flows(raw_csv):
    df, _ = ingest.clean_flows(ingest.read_flows(raw_csv), "cap")
    df["window"] = splits.assign_windows(df, 60)
    df["dup_group"] = ingest.duplicate_groups(df, ingest.feature_columns(df))
    return df


@pytest.fixture(scope="session")
def real():
    if not (config.PROCESSED / dataset.PARQUET).exists():
        pytest.skip("processed CIC-IDS2017 data not present")
    return dataset.load()
