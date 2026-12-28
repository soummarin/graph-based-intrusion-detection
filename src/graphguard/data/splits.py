"""Leakage-aware evaluation protocols.

Whole time windows are the unit of assignment in every protocol, so a graph snapshot is
always owned by exactly one partition and no message can pass between partitions.

``random``       windows shuffled at random. Optimistic: neighbouring minutes are split apart.
``temporal``     within each capture, train < validation < test in time, cut on the attack timeline
                 with a purge gap. Same campaign, later in time.
``unseen_<fam>`` every capture containing that family is held out. Different day/session and an
                 attack family the model never saw. The hardest and most realistic question.

``eval_mask`` drops evaluation flows whose near-duplicate exists in training or validation.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

TRAIN, VAL, TEST, UNUSED = 0, 1, 2, -1


def assign_windows(df: pd.DataFrame, seconds: int) -> np.ndarray:
    key = df["capture"].astype(str) + "|" + df["timestamp"].dt.floor(f"{seconds}s").astype(str)
    return pd.factorize(key)[0].astype("int32")


def _window_table(df):
    return df.groupby("window").agg(capture=("capture", "first"), t=("timestamp", "min"),
                                    attacks=("y", "sum"), family=("family", lambda s: s[s != "Benign"].mode().iat[0]
                                                                   if (s != "Benign").any() else "Benign"))


def _temporal(table: pd.DataFrame, fractions, purge: int) -> pd.Series:
    """Cut each capture where the cumulative number of *attack-active minutes* reaches the fractions."""
    out = pd.Series(TRAIN, index=table.index)
    for _, part in table.sort_values("t").groupby("capture", sort=False):
        active = part.index[part["attacks"] > 0]
        if len(active) >= 10:
            order = {w: i for i, w in enumerate(part.index)}
            hits = [int(round(len(active) * f)) for f in np.cumsum(fractions)[:2]]
            a, b = (order[active[h]] if h < len(active) else len(part) for h in hits)
        else:
            a, b = (int(len(part) * f) for f in np.cumsum(fractions)[:2])
        idx = part.index.to_numpy()
        out[idx[a:b]], out[idx[b:]] = VAL, TEST
        for cut in (a, b):
            out[idx[cut:cut + purge]] = UNUSED
    return out


def make_split(df: pd.DataFrame, protocol: str, seed: int = 0, fractions=(0.6, 0.2, 0.2), purge: int = 1) -> np.ndarray:
    table = _window_table(df)
    if protocol == "random":
        rng, out = np.random.default_rng(seed), pd.Series(TRAIN, index=table.index)
        for _, part in table.groupby(["capture", table["attacks"] > 0]):
            idx = rng.permutation(part.index.to_numpy())
            a, b = (round(len(idx) * f) for f in np.cumsum(fractions)[:2])
            out[idx[a:b]], out[idx[b:]] = VAL, TEST
    elif protocol == "temporal":
        out = _temporal(table, fractions, purge)
    elif protocol.startswith("unseen_"):
        fam = {"dos_ddos": "DoS/DDoS", "port_scan": "Port Scan", "web_attack": "Web Attack", "botnet": "Botnet",
               "brute_force": "Brute Force", "infiltration": "Infiltration"}[protocol[len("unseen_"):]]
        held = set(table.loc[table["family"] == fam, "capture"])
        if not held:
            raise ValueError(f"No capture contains {fam}")
        inner = table[~table["capture"].isin(held)]
        if inner["attacks"].sum() == 0:
            raise ValueError("Training captures contain no attacks")
        out = pd.Series(TEST, index=table.index)
        out[inner.index] = _temporal(inner, (0.8, 0.2, 0.0), purge).replace(TEST, VAL)
    else:
        raise ValueError(f"Unknown protocol {protocol}")
    return out.loc[df["window"]].to_numpy("int8")


def evaluation_mask(split: np.ndarray, groups: np.ndarray) -> np.ndarray:
    """True for rows that may be scored: no near-duplicate in an earlier partition."""
    ok = np.ones(len(split), bool)
    seen_train = np.unique(groups[split == TRAIN])
    seen_val = np.unique(groups[split == VAL])
    ok[split == VAL] = ~np.isin(groups[split == VAL], seen_train)
    ok[split == TEST] = ~np.isin(groups[split == TEST], np.union1d(seen_train, seen_val))
    return ok


def check_split(df: pd.DataFrame, split: np.ndarray, mask: np.ndarray, protocol: str) -> dict:
    """Assertions run before every experiment. Raises on any leak."""
    owners = pd.DataFrame({"w": df["window"], "s": split}).query("s >= 0").groupby("w")["s"].nunique()
    assert (owners == 1).all(), "a time window is shared between partitions"
    g = df["dup_group"].to_numpy()
    scored = g[(split == TEST) & mask]
    assert not np.isin(scored, g[(split == TRAIN) | (split == VAL)]).any(), "near-duplicates leak into test"
    if protocol == "temporal":
        for _, part in df.assign(s=split).groupby("capture"):
            lim = part.groupby("s")["timestamp"].agg(["min", "max"])
            assert lim.loc[TRAIN, "max"] < lim.loc[VAL, "min"] <= lim.loc[VAL, "max"] < lim.loc[TEST, "min"]
    if protocol.startswith("unseen_"):
        tr = set(df.loc[(split >= 0) & (split != TEST), "family"]) - {"Benign"}
        fam = df.loc[(split == TEST) & (df["y"] == 1), "family"].mode().iat[0]
        assert fam not in tr, "held-out family present in training"
    y = df["y"].to_numpy()
    return {name: {"flows": int((split == k).sum()), "attacks": int(y[split == k].sum()),
                   "scored_flows": int(((split == k) & mask).sum()), "scored_attacks": int(y[(split == k) & mask].sum())}
            for name, k in (("train", TRAIN), ("val", VAL), ("test", TEST))}
