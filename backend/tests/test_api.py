import json

import pytest

from graphguard.models.bundle import KINDS

from .conftest import EMAIL, PASSWORD, work


def test_everything_needs_a_login(client, auth):
    for path in ("/api/datasets", "/api/models", "/api/runs", "/api/analytics/overview", "/api/settings", "/api/experiments/summary", "/api/reports"):
        assert client.get(path).status_code == 401
    assert client.get("/api/health").json()["database"] == "postgresql"


def test_setup_closes_after_first_account(client, auth):
    assert client.post("/api/auth/setup", json={"email": "b@example.test", "password": "another-pass-2"}).status_code == 409


def test_login_roles_and_password_storage(client, auth):
    from backend.app.core.security import hash_password, verify_password
    h = hash_password("abc")
    assert "abc" not in h and verify_password("abc", h) and not verify_password("abd", h)
    assert client.post("/api/auth/users", headers=auth, json={"email": "ana@example.test", "password": "analyst-pass-1"}).status_code == 201
    t = client.post("/api/auth/login", data={"username": "ana@example.test", "password": "analyst-pass-1"}).json()["access_token"]
    ana = {"Authorization": f"Bearer {t}"}
    assert client.get("/api/auth/me", headers=ana).json()["role"] == "analyst"
    assert client.get("/api/audit", headers=ana).status_code == 403
    assert client.put("/api/settings", headers=ana, json={"replay_seconds_per_window": 1}).status_code == 403
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {t}x"}).status_code == 401


def test_upload_rejections(client, auth):
    up = lambda name, body: client.post("/api/datasets", headers=auth, files={"file": (name, body)}, data={"name": "bad"})
    assert up("x.exe", b"abc").status_code == 415
    assert up("x.csv", b"\x00\x01binary").status_code == 415
    assert up("x.csv", b"").status_code == 422
    r = up("x.csv", b"a,b\n1,2\n").json()
    assert r["status"] == "invalid" and "source_ip" in r["validation"]["missing"]
    assert client.post(f"/api/datasets/{r['id']}/preprocess", headers=auth).status_code == 409


def test_size_limit(client, auth, monkeypatch):
    from backend.app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "max_upload_mb", 0)
    assert client.post("/api/datasets", headers=auth, files={"file": ("a.csv", b"a,b\n1,2")}, data={"name": "big"}).status_code == 413


def test_bad_rows_fail_the_job_not_the_worker(client, auth):
    head = "Source IP,Destination IP,Destination Port,Protocol,Timestamp,Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Label\n"
    r = client.post("/api/datasets", headers=auth, files={"file": ("a.csv", head + "a,b,80,6,7/7/2017 3:00,1,1,1,1,1,NotALabel\n")}, data={"name": "odd"}).json()
    client.post(f"/api/datasets/{r['id']}/preprocess", headers=auth)
    work()
    d = client.get(f"/api/datasets/{r['id']}", headers=auth).json()
    assert d["status"] == "invalid" and "NotALabel" in d["validation"]["problem"]


def test_preprocessing_result(client, auth, dataset):
    assert dataset["status"] == "ready" and dataset["rows"] > 3000 and dataset["has_labels"] and dataset["stats"]["windows"] > 10
    page = client.get(f"/api/datasets/{dataset['id']}/flows", headers=auth, params={"address": "172.16.0.1", "limit": 5}).json()
    assert page["total"] > 0 and all("172.16.0.1" in (f["source_ip"], f["destination_ip"]) for f in page["items"])


@pytest.mark.parametrize("kind", list(KINDS))
def test_every_model_completes_a_run(run_model, dataset, kind):
    run = run_model(kind)
    assert run["status"] == "completed", run["error"]
    s = run["summary"]
    assert s["flows"] == dataset["rows"] == sum(s["classes"].values()) and len(run["provenance"]["model_sha256"]) == 64


# A real weakness, kept visible: the trees learned absolute flow counts from full attack minutes and miss the
# final, partial DDoS minute contained in the demo file. See docs/LIMITATIONS.md.
_BRITTLE = pytest.param("xgboost_graph", marks=pytest.mark.xfail(strict=True, reason="count thresholds do not transfer to a partial attack minute"))


@pytest.mark.parametrize("kind", [k for k in KINDS if k != "xgboost_graph"] + [_BRITTLE])
def test_models_detect_real_heldout_attacks(run_model, kind):
    e = run_model(kind)["summary"]["evaluation"]
    assert e["recall"] > 0.5 and e["fpr"] < 0.1


def test_api_scores_equal_the_research_code(client, auth, run_model, dataset):
    """The served score of each flow must equal a direct call on the same data."""
    from backend.app.services import datasets as D, inference as I
    from graphguard.models.bundle import Bundle
    from graphguard import config
    run = run_model("sage")
    direct = Bundle.load(config.ARTIFACTS / "sage_binary").malicious_score(D.load(dataset["id"]))
    items = client.get(f"/api/runs/{run['id']}/detections", headers=auth, params={"limit": 50}).json()["items"]
    assert items and all(abs(direct[d["row"]] - d["score"]) < 1e-5 for d in items)
    del I


def test_detection_filters_and_triage(client, auth, run_model):
    run = run_model("sage")
    r = client.get(f"/api/runs/{run['id']}/detections", headers=auth, params={"triage": "anomaly_unclassified"}).json()
    assert all(d["predicted_class"] == "Benign" for d in r["items"])
    csv = client.get(f"/api/runs/{run['id']}/detections.csv", headers=auth).text
    assert csv.startswith("row,timestamp,source_ip") and csv.count("\n") == run["summary"]["stored_records"] + 1


def test_graph_and_anomalies(client, auth, run_model):
    rid = run_model("sage")["id"]
    w = max(client.get(f"/api/runs/{rid}/windows", headers=auth).json(), key=lambda w: w["malicious"])
    g = client.get(f"/api/runs/{rid}/graph", headers=auth, params={"window": w["window"]}).json()
    ids = {n["id"] for n in g["nodes"]}
    assert g["edges"] and all(e["source"] in ids and e["target"] in ids for e in g["edges"])
    assert sum(e["malicious"] for e in g["edges"]) == w["malicious"]
    a = client.get(f"/api/runs/{rid}/anomalies", headers=auth).json()
    assert sum(a["agreement"].values()) == run_model("sage")["summary"]["flows"] and a["nodes"][0]["reasons"]


@pytest.mark.parametrize("kind,method", [("xgboost", "shap"), ("random_forest", "shap"), ("logreg", "shap"), ("mlp", "shap"),
                                         ("gcn", "graph"), ("sage", "graph"), ("gat", "graph"), ("gat", "attention")])
def test_explanations(client, auth, run_model, kind, method):
    rid = run_model(kind)["id"]
    d = client.get(f"/api/runs/{rid}/detections", headers=auth, params={"limit": 1}).json()["items"][0]
    url = f"/api/runs/{rid}/explanations/{d['row']}"
    r = client.get(url, headers=auth, params={"method": method})
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["flow"]["source"] == d["source_ip"] and e["caveat"]
    assert e["features"] if method == "shap" else e.get("edges") or e.get("attention")
    assert client.get(url, headers=auth, params={"method": method}).json() == e     # stored, not recomputed
    if kind == "gcn":
        assert client.get(url, headers=auth, params={"method": "shap"}).status_code == 422


def test_model_activation(client, auth, dataset):
    m = client.get("/api/models", headers=auth).json()[0]
    assert client.patch(f"/api/models/{m['id']}", headers=auth, json={"active": False}).json()["active"] is False
    assert client.post("/api/runs", headers=auth, json={"dataset_id": dataset["id"], "model_id": m["id"]}).status_code == 409
    assert client.patch(f"/api/models/{m['id']}", headers=auth, json={"active": True}).json()["active"] is True
    assert client.post("/api/models", headers=auth, json={"artifact": "../etc"}).status_code == 422
    assert client.post("/api/models", headers=auth, json={"artifact": "nope"}).status_code == 404


def test_replay_is_labelled_as_simulation(client, auth, dataset):
    m = next(m for m in client.get("/api/models", headers=auth).json() if m["kind"] == "sage")
    with client.stream("GET", "/api/stream/replay", headers=auth, params={"dataset_id": dataset["id"], "model_id": m["id"], "speed": 0.05}) as r:
        events = [b.split("\n") for b in "".join(r.iter_text()).strip().split("\n\n")]
    assert json.loads(events[0][1][6:])["simulation"] is True and events[-1][0] == "event: end"
    seen = [json.loads(e[1][6:]) for e in events[1:-1]]
    assert sum(e["flows"] for e in seen) == dataset["rows"] and sum(e["malicious"] for e in seen) > 0


def test_reports_are_escaped(client, auth, run_model):
    rid = run_model("sage")["id"]
    rep = client.post("/api/reports", headers=auth, json={"run_id": rid, "title": "<script>x</script>"}).json()
    html = client.get(f"/api/reports/{rep['id']}/export", headers=auth).text
    assert "<script>" not in html and "&lt;script&gt;" in html and "Provenance" in html
    assert client.get(f"/api/reports/{rep['id']}/export", headers=auth, params={"format": "json"}).json()["run_id"] == rid


def test_analytics_settings_audit(client, auth, run_model):
    run_model("sage")
    o = client.get("/api/analytics/overview", headers=auth).json()
    assert o["runs"] >= 1 and o["flows_analysed"] > 0 and o["latest"]["timeline"]
    s = client.get("/api/experiments/summary", headers=auth).json()
    assert any(r["model"] == "attacker_ip_rule" for r in s)
    assert client.put("/api/settings", headers=auth, json={"replay_seconds_per_window": 0.5}).json()["replay_seconds_per_window"] == 0.5
    assert {"setup", "dataset_uploaded", "run_created"} <= {a["action"] for a in client.get("/api/audit", headers=auth, params={"limit": 500}).json()}


def test_login_rate_limit(client, auth):
    codes = [client.post("/api/auth/login", data={"username": EMAIL, "password": "wrong"}).status_code for _ in range(8)]
    assert 429 in codes and 200 not in codes
    assert client.post("/api/auth/login", data={"username": EMAIL, "password": PASSWORD}).status_code == 429


def test_delete_dataset_cascades(client, auth, dataset):
    r = client.delete(f"/api/datasets/{dataset['id']}", headers=auth)
    assert r.status_code == 204 and client.get(f"/api/datasets/{dataset['id']}", headers=auth).status_code == 404
    assert not [x for x in client.get("/api/runs", headers=auth).json() if x["dataset_id"] == dataset["id"]]
