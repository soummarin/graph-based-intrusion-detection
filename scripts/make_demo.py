"""Cut small upload-ready CSVs from the *held-out temporal test windows* of the raw files.

Every row is an original CIC-IDS2017 row; nothing is generated. The models have never seen these windows.
"""
import _path  # noqa: F401
import pandas as pd

from graphguard import config
from graphguard.data import dataset, ingest, splits

cfg = config.load_config()
df = dataset.load(["capture", "timestamp", "window", "y", "family"])
split = splits.make_split(df, "temporal", 0, cfg["fractions"], cfg["purge_windows"])
test = df[split == splits.TEST].groupby(["capture", "window"]).agg(t=("timestamp", "min"), n=("y", "size"), bad=("y", "sum")).reset_index()
out = config.ROOT / "datasets" / "demo"
out.mkdir(parents=True, exist_ok=True)
parts = []
for cap, g in test.groupby("capture"):
    hot = g[(g["bad"] > 0) & (g["n"] < 4000)].nlargest(3, "bad")
    calm = g[(g["bad"] == 0) & (g["n"] < 1200)].head(3)
    keep = set(pd.concat([hot, calm])["t"].dt.floor("min"))
    raw = pd.read_csv(config.RAW / f"{cap}.pcap_ISCX.csv", encoding="cp1252", low_memory=False, dtype=str)
    ts = ingest.parse_timestamps(raw[next(c for c in raw if c.strip() == "Timestamp")]).dt.floor("min")
    parts.append(raw[ts.isin(keep)])
    print(cap, len(parts[-1]), "flows from", len(keep), "windows")
pd.concat(parts).to_csv(out / "heldout_mixed_attacks.csv", index=False, encoding="cp1252")
