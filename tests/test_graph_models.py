import networkx as nx
import numpy as np
import pytest
import torch

from graphguard.anomaly.detectors import AnomalyEngine, combine, triage
from graphguard.data import ingest
from graphguard.data.preprocess import Preprocessor
from graphguard.evaluation import metrics as M
from graphguard.explainability import explain as X
from graphguard.graph import analysis
from graphguard.graph.builder import CONTEXT_FEATURES, NODE_FEATURES, build_graph, split_attacker
from graphguard.models.bundle import KINDS, Bundle
from graphguard.models.gnn import EdgeGNN, sample_incident
from graphguard.training import train as T

CFG = {"hidden": 16, "layers": 2, "heads": 2, "dropout": 0.0, "lr": 0.01, "weight_decay": 0, "epochs": 3, "patience": 3,
       "windows_per_batch": 4, "max_edges_per_window": 100, "fanout": 5, "batch_size": 128}


@pytest.fixture
def setup(flows):
    pre = Preprocessor().fit(flows, ingest.feature_columns(flows))
    g = build_graph(flows)
    tr = flows["window"].to_numpy() < flows["window"].max() * 0.7
    return flows, pre, g, pre.transform(flows), flows["y"].to_numpy("int64"), tr


def fit(kind, setup, classes=1):
    df, pre, g, x, y, tr = setup
    if kind in ("gcn", "sage", "gat"):
        m, h = T.fit_gnn(kind, g, x, y, tr, ~tr, ~tr, CFG, 0, classes)
    elif kind.startswith("mlp"):
        xx = np.hstack([x, g.context]) if "graph" in kind else x
        m, h = T.fit_mlp(xx[tr], y[tr], xx[~tr], y[~tr], CFG | {"hidden": [16]}, 0)
    elif kind.startswith("xgb"):
        xx = np.hstack([x, g.context]) if "graph" in kind else x
        m, h = T.fit_xgboost(xx[tr], y[tr], xx[~tr], y[~tr], dict(n_estimators=10, max_depth=3, early_stopping_rounds=5), 0)
    else:
        m, h = T.fit_sklearn(kind, x[tr], y[tr], dict(C=1, max_iter=200) if kind == "logreg" else dict(n_estimators=10, max_depth=5), 0)
    return Bundle(kind, m, pre), h


def test_every_flow_is_one_edge_with_its_own_endpoints(setup):
    df, _, g, *_ = setup
    assert g.edge_index.shape == (2, len(df)) and g.x.shape[1] == len(NODE_FEATURES) and g.context.shape == (len(df), len(CONTEXT_FEATURES))
    assert (g.node_address[g.edge_index[0]] == df["source_ip"].to_numpy()).all()
    assert (g.node_address[g.edge_index[1]] == df["destination_ip"].to_numpy()).all()
    assert (g.node_window[g.edge_index[0]] == df["window"].to_numpy()).all()


def test_degrees_match_networkx(setup):
    df, _, g, *_ = setup
    w = int(df["window"].iloc[0])
    nxg = analysis.to_networkx(df[df["window"] == w])
    for n in np.flatnonzero(g.node_window == w):
        a = g.node_address[n]
        assert round(np.expm1(g.x[n, 0])) == nxg.out_degree(a, weight="flows")
        assert round(np.expm1(g.x[n, 3])) == nxg.in_degree(a)


def test_labels_do_not_influence_the_graph(setup):
    df, _, g, *_ = setup
    h = build_graph(df.assign(y=1 - df["y"], family="x", label="x"))
    assert np.array_equal(g.x, h.x) and np.array_equal(g.context, h.context)


def test_attacker_split_changes_topology_only(setup):
    df, pre, _, x, *_ = setup
    d = split_attacker(df, 8)
    assert d.loc[df["y"] == 1, "source_ip"].nunique() == 8
    assert (d.loc[df["y"] == 0, "source_ip"] == df.loc[df["y"] == 0, "source_ip"]).all()
    assert np.array_equal(pre.transform(d), x)


@pytest.mark.parametrize("kind", ["gcn", "sage", "gat"])
def test_gnn_outputs_one_logit_vector_per_flow(setup, kind):
    df, _, g, x, *_ = setup
    m = EdgeGNN(kind, g.x.shape[1], x.shape[1], classes=3, hidden=16, heads=2)
    out = m(torch.tensor(g.x), torch.tensor(g.edge_index), torch.tensor(x))
    assert out.shape == (len(df), 3)
    sub = m.eval()(torch.tensor(g.x), torch.tensor(g.edge_index), torch.tensor(x), torch.tensor([5, 2]))
    full = m(torch.tensor(g.x), torch.tensor(g.edge_index), torch.tensor(x))
    torch.testing.assert_close(sub, full[[5, 2]])


@pytest.mark.parametrize("kind", ["gcn", "sage", "gat"])
def test_no_messages_between_windows(setup, kind):
    df, _, g, x, *_ = setup
    m = EdgeGNN(kind, g.x.shape[1], x.shape[1], hidden=16, heads=2).eval()
    w = g.edge_window[0]
    base = m(torch.tensor(g.x), torch.tensor(g.edge_index), torch.tensor(x))
    x2 = x.copy()
    x2[g.edge_window != w] += 5
    out = m(torch.tensor(g.x), torch.tensor(g.edge_index), torch.tensor(x2))
    torch.testing.assert_close(base[g.edge_window == w], out[g.edge_window == w])


def test_fanout_sampling_bounds_messages():
    ei = torch.stack([torch.arange(100), torch.arange(100) % 3])
    keep = sample_incident(ei, 7)
    assert (torch.bincount(ei[1][keep]) == 7).all() and len(keep.unique()) == 21


@pytest.mark.parametrize("kind", list(KINDS))
def test_save_load_identical_predictions(setup, kind, tmp_path):
    df = setup[0]
    b, _ = fit(kind, setup)
    p = b.raw(df)
    b.save(tmp_path / "m")
    q = Bundle.load(tmp_path / "m").raw(df)
    np.testing.assert_allclose(p, q, atol=1e-6)
    np.testing.assert_allclose(p.sum(1), 1, atol=1e-5)
    assert not list((tmp_path / "m").glob("*.pkl")) and not list((tmp_path / "m").glob("*.pt"))


def test_tampered_artifact_is_refused(setup, tmp_path):
    b, _ = fit("mlp", setup)
    b.save(tmp_path / "m")
    f = tmp_path / "m" / "model.safetensors"
    f.write_bytes(f.read_bytes()[:-1] + b"\x01")
    with pytest.raises(ValueError, match="Integrity"):
        Bundle.load(tmp_path / "m")


@pytest.mark.parametrize("kind", ["sage", "mlp", "xgboost", "random_forest"])
def test_training_is_reproducible(setup, kind):
    df = setup[0]
    np.testing.assert_allclose(fit(kind, setup)[0].raw(df), fit(kind, setup)[0].raw(df), atol=1e-6)


def test_prediction_does_not_depend_on_row_order_or_addresses(setup):
    df = setup[0]
    b, _ = fit("sage", setup)
    p, perm = b.raw(df)[:, 1], np.random.default_rng(0).permutation(len(df))
    np.testing.assert_allclose(b.raw(df.iloc[perm].reset_index(drop=True))[:, 1], p[perm], atol=1e-4)
    renamed = df.assign(source_ip="n" + df["source_ip"], destination_ip="n" + df["destination_ip"])
    np.testing.assert_allclose(b.raw(renamed)[:, 1], p, atol=1e-4)


def test_training_refuses_shared_windows(setup):
    df, _, g, x, y, _ = setup
    tr = np.arange(len(df)) % 2 == 0
    with pytest.raises(AssertionError, match="leakage"):
        T.fit_gnn("gcn", g, x, y, tr, ~tr, ~tr, CFG, 0)


@pytest.mark.parametrize("kind", ["logreg", "xgboost", "xgboost_graph"])
def test_shap_adds_up_to_the_prediction(setup, kind):
    df, _, g, x, *_ = setup
    b, _ = fit(kind, setup)
    inp = b.tabular(df, g, x)
    v, base = X.shap_values(b, inp[:20], inp)
    p = np.clip(b.raw(df, g, x)[:20, 1], 1e-9, 1 - 1e-9)
    np.testing.assert_allclose(v.sum(1) + base, np.log(p / (1 - p)), atol=1e-2)


@pytest.mark.parametrize("kind", ["gcn", "sage", "gat"])
def test_graph_explanation(setup, kind):
    df, _, g, x, *_ = setup
    b, _ = fit(kind, setup)
    row = int(np.flatnonzero(df["y"])[0])
    e = X.explain_gnn(b, g, x, row, epochs=20)
    assert {df["source_ip"][row], df["destination_ip"][row]} <= {n["address"] for n in e["nodes"]}
    assert all(0 <= d["importance"] <= 1 for d in e["edges"])
    p = b.raw(df, g, x)[row, 1]
    assert abs(1 / (1 + np.exp(-e["logit"])) - p) < 1e-3   # the explained sub-graph reproduces the prediction


def test_attention_sums_to_one_per_receiver(setup):
    df, _, g, x, *_ = setup
    b, _ = fit("gat", setup)
    rows = X.attention(b, g, x, 0)
    tot = {}
    for r in rows:
        tot[r["receiver"]] = tot.get(r["receiver"], 0) + r["attention"]
    assert all(t <= 1.001 for t in tot.values()) and len(rows) > 0
    with pytest.raises(ValueError):
        X.attention(fit("gcn", setup)[0], g, x, 0)


def test_anomaly_engine_roundtrip(setup, tmp_path):
    df, pre, g, x, y, _ = setup
    e = AnomalyEngine().fit(df, pre, g, y == 0)
    s = e.scores(df, g, x)
    e.save(tmp_path / "a")
    t = AnomalyEngine.load(tmp_path / "a").scores(df)
    for k in s:
        np.testing.assert_allclose(s[k], t[k], atol=1e-6)
    assert s["graph_structure"][y == 1].mean() > s["graph_structure"][y == 0].mean()


def test_anomaly_alone_is_never_called_malicious():
    T_, F_ = np.array([True]), np.array([False])
    assert triage(T_, F_)[0] == "anomaly_unclassified"
    assert triage(T_, F_, truth=F_)[0] == "false_positive"
    assert triage(F_, F_, truth=T_)[0] == "missed_attack"


def test_structure_may_alert_alone_but_flow_detectors_must_agree():
    f = {"graph_structure": np.array([1, 0, 0], bool), "isolation_forest": np.array([0, 1, 1], bool), "statistical": np.array([0, 1, 0], bool)}
    assert combine(f).tolist() == [True, True, False]


def test_metrics_match_hand_calculation():
    m = M.binary_metrics(np.array([0, 0, 0, 1, 1]), np.array([.1, .9, .2, .8, .3]), 0.5)
    assert m["confusion"] == [[2, 1], [1, 1]] and m["fpr"] == pytest.approx(1 / 3) and m["fnr"] == 0.5 and m["precision"] == 0.5
    assert 0.3 < M.best_threshold(np.array([0, 0, 1, 1]), np.array([.1, .3, .7, .9])) <= 0.7


def test_scan_pattern_is_found():
    import pandas as pd
    d = pd.DataFrame({"source_ip": "a", "destination_ip": "b", "destination_port": range(200), "flow_duration": 1.0, "total_length_of_fwd_packets": 0.0})
    p = analysis.suspicious_patterns(analysis.to_networkx(d))
    assert p[0]["pattern"] == "vertical_scan" and nx.density(analysis.to_networkx(d)) == 0.5
