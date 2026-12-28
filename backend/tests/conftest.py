"""Integration tests on a real PostgreSQL database (GG_TEST_DATABASE_URL), real artifacts and real held-out flows."""
import os
import tempfile
from pathlib import Path

import pytest

os.environ["GG_DATABASE_URL"] = os.environ.get("GG_TEST_DATABASE_URL", "postgresql+psycopg://graphguard@localhost:5432/graphguard_test")
os.environ["GG_STORAGE_DIR"] = tempfile.mkdtemp()
os.environ["GG_EMBEDDED_WORKER"] = "false"   # tests drive the worker explicitly
os.environ["GG_LOGIN_ATTEMPTS_PER_MINUTE"] = "5"

from fastapi.testclient import TestClient  # noqa: E402

from backend.app.database.session import Base, engine  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.workers import jobs  # noqa: E402

DEMO = Path(__file__).resolve().parents[2] / "datasets" / "demo" / "heldout_mixed_attacks.csv"
EMAIL, PASSWORD = "admin@example.test", "test-password-1"


@pytest.fixture(scope="session")
def client():
    try:
        Base.metadata.drop_all(engine())
    except Exception as e:
        pytest.skip(f"PostgreSQL is not available: {e}")
    Base.metadata.create_all(engine())
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def auth(client):
    assert client.get("/api/auth/setup").json() == {"needs_setup": True}
    r = client.post("/api/auth/setup", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 201
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def work():
    while jobs.process_one():
        pass


@pytest.fixture(scope="session")
def dataset(client, auth):
    with open(DEMO, "rb") as fh:
        r = client.post("/api/datasets", headers=auth, files={"file": ("demo.csv", fh)}, data={"name": "Demo"})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["status"] == "uploaded" and d["validation"]["valid"]
    assert client.post(f"/api/datasets/{d['id']}/preprocess", headers=auth).status_code == 202
    work()
    return client.get(f"/api/datasets/{d['id']}", headers=auth).json()


@pytest.fixture(scope="session")
def run_model(client, auth, dataset):
    cache = {}

    def go(kind, task="binary"):
        if (kind, task) not in cache:
            m = next(m for m in client.get("/api/models", headers=auth).json() if m["kind"] == kind and m["task"] == task)
            r = client.post("/api/runs", headers=auth, json={"dataset_id": dataset["id"], "model_id": m["id"]})
            assert r.status_code == 202, r.text
            work()
            cache[kind, task] = client.get(f"/api/runs/{r.json()['id']}", headers=auth).json()
        return cache[kind, task]
    return go
