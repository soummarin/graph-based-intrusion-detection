import numpy as np
import pandas as pd
import pytest

from graphguard.data import ingest, schema, splits
from graphguard.data.preprocess import Preprocessor


def test_label_repair_and_taxonomy():
    assert schema.normalise_label("Web Attack \x96 XSS") == "Web Attack - XSS"
    assert schema.normalise_label("Web Attack \u2013 Sql Injection ") == "Web Attack - Sql Injection"
    assert schema.normalise_label("DoS slowloris") == "DoS slowloris"
    assert set(schema.TAXONOMY.values()) == set(schema.FAMILIES)


def test_missing_columns_are_reported(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(ingest.SchemaError, match="source_ip"):
        ingest.read_flows(p)


def test_afternoon_clock_is_restored():
    ts = ingest.parse_timestamps(pd.Series(["7/7/2017 3:56", "6/7/2017 9:15"]))
    assert ts.iloc[0] == pd.Timestamp("2017-07-07 15:56") and ts.iloc[1] == pd.Timestamp("2017-07-06 09:15")


def test_cleaning_removes_infinities(flows):
    assert np.isfinite(flows[["flow_bytes_s"]].to_numpy()).all()


def test_no_identifier_reaches_models(flows):
    cols = ingest.feature_columns(flows)
    assert not set(cols) & {*schema.EXCLUDED, "y", "family", "label", "window", "dup_group", "capture"}


def test_near_duplicates_share_a_group(flows):
    cols = ingest.feature_columns(flows)
    two = pd.concat([flows.iloc[[0]], flows.iloc[[0]]], ignore_index=True)
    two["flow_duration"] = [1000.0, 1004.0]
    g = ingest.duplicate_groups(two, cols)
    two.loc[1, "flow_duration"] = 2000.0
    h = ingest.duplicate_groups(two, cols)
    assert g[0] == g[1] and h[0] != h[1]


def test_preprocessor_only_uses_training_rows(flows):
    cols, tr = ingest.feature_columns(flows), np.arange(len(flows)) < 300
    a = Preprocessor().fit(flows[tr], cols)
    changed = flows.copy()
    changed.loc[~tr, cols] = 1e9
    b = Preprocessor().fit(changed[tr], cols)
    assert a.to_dict() == b.to_dict() and a.n_fit_rows == 300 and "constant" in a.dropped


def test_preprocessor_roundtrip(flows, tmp_path):
    p = Preprocessor().fit(flows, ingest.feature_columns(flows))
    p.save(tmp_path / "p.json")
    np.testing.assert_allclose(Preprocessor.load(tmp_path / "p.json").transform(flows), p.transform(flows))


@pytest.mark.parametrize("protocol", ["random", "temporal"])
def test_splits_share_no_window_and_no_duplicates(flows, protocol):
    s = splits.make_split(flows, protocol)
    m = splits.evaluation_mask(s, flows["dup_group"].to_numpy())
    splits.check_split(flows, s, m, protocol)
    assert {0, 1, 2} <= set(s)


def test_check_split_detects_a_leak(flows):
    s = np.arange(len(flows)) % 3   # flow-level split: windows are shared
    with pytest.raises(AssertionError, match="window"):
        splits.check_split(flows, s, np.ones(len(flows), bool), "random")


@pytest.mark.realdata
@pytest.mark.parametrize("protocol", ["random", "temporal", "unseen_dos_ddos", "unseen_port_scan", "unseen_web_attack"])
def test_real_splits_are_leak_free(real, protocol):
    s = splits.make_split(real, protocol)
    splits.check_split(real, s, splits.evaluation_mask(s, real["dup_group"].to_numpy()), protocol)


@pytest.mark.realdata
def test_real_label_counts(real):
    assert real["label"].value_counts().to_dict() == {
        "BENIGN": 393437, "PortScan": 158930, "DDoS": 128027, "Web Attack - Brute Force": 1507,
        "Web Attack - XSS": 652, "Web Attack - Sql Injection": 21}
