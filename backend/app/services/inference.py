"""Model loading, detection runs, graph views and explanations."""
import json
import threading
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi import HTTPException
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from graphguard.anomaly.detectors import AnomalyEngine, combine, triage
from graphguard.data.ingest import sha256
from graphguard.evaluation import metrics as M
from graphguard.explainability import explain as X
from graphguard.graph import analysis
from graphguard.graph.builder import build_graph
from graphguard.models.bundle import DISPLAY, KINDS, Bundle

from ..core.config import get_settings
from ..models import entities as E
from ..repositories import repo
from . import datasets as D

_lock = threading.Lock()


# ------------------------------------------------------------------ registry
def register(db: Session, artifact: str) -> E.ModelRecord:
    """Add an artifact directory to the registry; a changed artifact becomes a new version."""
    root = get_settings().artifacts_dir.resolve()
    path = (root / artifact).resolve()
    if path.parent != root or not (path / "metadata.json").exists():
        raise HTTPException(404, f"No model artifact named {artifact}")
    meta = json.loads((path / "metadata.json").read_text())
    digest = sha256(path / meta["model_file"])
    old = db.scalar(select(E.ModelRecord).where(E.ModelRecord.artifact == artifact, E.ModelRecord.artifact_sha256 == digest))
    if old:
        return old
    load_bundle(str(path), digest)   # verifies hashes and types before anything is registered
    name = DISPLAY[meta["kind"]] + (" (multiclass)" if meta["task"] == "multiclass" else "")
    for prev in db.scalars(select(E.ModelRecord).where(E.ModelRecord.name == name)):
        prev.active = False           # its files have been replaced on disk
    keep = {k: v for k, v in meta.items() if k not in ("hparams",)}
    rec = E.ModelRecord(name=name, version=repo.next_version(db, E.ModelRecord, name), kind=meta["kind"], task=meta["task"],
                        artifact=artifact, artifact_sha256=digest, meta=keep)
    db.add(rec)
    db.flush()
    return rec


def sync_registry(db: Session) -> int:
    n = 0
    for p in sorted(get_settings().artifacts_dir.glob("*/metadata.json")):
        register(db, p.parent.name)
        n += 1
    return n


@lru_cache(maxsize=6)
def _cached(path: str, digest: str) -> Bundle:
    b = Bundle.load(Path(path))
    if b.meta["sha256"][b.meta["model_file"]] != digest:
        raise ValueError("The artifact on disk is not the registered version.")
    return b


def load_bundle(path: str, digest: str) -> Bundle:
    with _lock:
        return _cached(path, digest)


def bundle_for(rec: E.ModelRecord) -> Bundle:
    try:
        return load_bundle(str((get_settings().artifacts_dir / rec.artifact).resolve()), rec.artifact_sha256)
    except (ValueError, FileNotFoundError) as e:
        raise HTTPException(409, f"{rec.name} v{rec.version} cannot be loaded: {e}") from e


@lru_cache(maxsize=1)
def anomaly_engine() -> AnomalyEngine:
    return AnomalyEngine.load(get_settings().artifacts_dir / "anomaly_engine")


# ------------------------------------------------------------------ detection
def predict(bundle: Bundle, df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Score every flow with the classifier and, independently, with the anomaly detectors."""
    graph = build_graph(df)
    proba = bundle.raw(df, graph)
    score = 1 - proba[:, 0]
    bad = score >= threshold
    out = df[["timestamp", "source_ip", "destination_ip", "destination_port", "protocol", "window"]].copy()
    out["score"], out["probability"] = score, bundle.calibrate(score)
    attack = np.asarray(bundle.meta["classes"][1:], object)[proba[:, 1:].argmax(1)]
    out["predicted_class"] = np.where(bad, attack, "Benign")
    eng = anomaly_engine()
    flags = {}
    for name, s in eng.scores(df, graph).items():
        out[f"anomaly_{name}"] = s / eng.thresholds[name]    # 1.0 = alert level (99th percentile of reference)
        flags[name] = s >= eng.thresholds[name]
    out["anomaly"] = combine(flags)
    out["triage"] = triage(out["anomaly"].to_numpy(), bad)
    if "label" in df:
        out["true_label"], out["y"] = df["label"].to_numpy(), df["y"].to_numpy()
    return out


def run_folder(run_id: int) -> Path:
    p = get_settings().storage_dir / "runs"
    p.mkdir(parents=True, exist_ok=True)
    return p / f"{run_id}.parquet"


def summarise(out: pd.DataFrame, threshold: float) -> dict:
    bad = out["predicted_class"] != "Benign"
    per = out.assign(bad=bad).groupby(out["timestamp"].dt.floor("min")).agg(flows=("bad", "size"), malicious=("bad", "sum"), anomalies=("anomaly", "sum"))
    s = {
        "flows": len(out), "malicious": int(bad.sum()), "anomalies": int(out["anomaly"].sum()),
        "classes": {k: int(v) for k, v in out["predicted_class"].value_counts().items()},
        "triage": {k: int(v) for k, v in out["triage"].value_counts().items()},
        "timeline": [{"t": str(i), **{k: int(v) for k, v in r.items()}} for i, r in per.iterrows()],
        "top_sources": [{"address": k, "flows": int(v)} for k, v in out.loc[bad, "source_ip"].value_counts().head(10).items()],
        "top_targets": [{"address": k, "flows": int(v)} for k, v in out.loc[bad, "destination_ip"].value_counts().head(10).items()],
    }
    if "y" in out:   # labels present: report the measured quality on this very file
        y = out["y"].to_numpy()
        s["evaluation"] = M.binary_metrics(y, out["score"].to_numpy(), threshold)
        s["triage_with_labels"] = pd.Series(triage(out["anomaly"].to_numpy(), bad.to_numpy(), y == 1)).value_counts().to_dict()
        a = out["anomaly"].to_numpy()
        s["anomaly_evaluation"] = {"recall": float(a[y == 1].mean()) if y.any() else None,
                                   "fpr": float(a[y == 0].mean()) if (y == 0).any() else None}
    return s


def execute_run(db: Session, run: E.DetectionRun):
    bundle = bundle_for(repo.get_or_404(db, E.ModelRecord, run.model_id))
    out = predict(bundle, D.load(run.dataset_id), run.threshold)
    out.to_parquet(run_folder(run.id), index=False)
    run.summary = summarise(out, run.threshold)
    cap = get_settings().max_flagged_records
    flagged = out[(out["predicted_class"] != "Benign") | out["anomaly"]].nlargest(cap, "score")
    run.summary["stored_records"], run.summary["flagged_total"] = len(flagged), int(((out["predicted_class"] != "Benign") | out["anomaly"]).sum())
    rows = [dict(run_id=run.id, row=int(i), timestamp=r.timestamp.to_pydatetime(), source_ip=r.source_ip, destination_ip=r.destination_ip,
                 destination_port=int(r.destination_port), protocol=int(r.protocol), score=float(r.score), probability=float(r.probability),
                 predicted_class=r.predicted_class, triage=r.triage, true_label=getattr(r, "true_label", None),
                 anomaly={"flag": bool(r.anomaly), "isolation_forest": float(r.anomaly_isolation_forest),
                          "statistical": float(r.anomaly_statistical), "graph_structure": float(r.anomaly_graph_structure)})
            for i, r in zip(flagged.index, flagged.itertuples())]
    if rows:
        db.execute(insert(E.Detection), rows)


def load_run(db: Session, run_id: int) -> tuple[E.DetectionRun, pd.DataFrame]:
    run = repo.get_or_404(db, E.DetectionRun, run_id)
    if run.status != "completed":
        raise HTTPException(409, f"Detection run {run_id} is {run.status}.")
    return run, pd.read_parquet(run_folder(run_id))


# ------------------------------------------------------------------ graph view
def graph_view(out: pd.DataFrame, window: int | None, address: str | None, limit: int) -> dict:
    part = out if window is None else out[out["window"] == window]
    if address:
        part = part[(part["source_ip"] == address) | (part["destination_ip"] == address)]
    if part.empty:
        return {"nodes": [], "edges": [], "total_edges": 0, "stats": {}, "patterns": []}
    bad = part["predicted_class"] != "Benign"
    e = part.assign(bad=bad).groupby(["source_ip", "destination_ip"]).agg(
        flows=("score", "size"), malicious=("bad", "sum"), anomalies=("anomaly", "sum"), max_score=("score", "max"),
        ports=("destination_port", "nunique")).reset_index()
    total = len(e)
    e = e.sort_values(["malicious", "anomalies", "flows"], ascending=False).head(limit)
    n = pd.concat([part[["source_ip"]].assign(bad=bad, k="out").rename(columns={"source_ip": "a"}),
                   part[["destination_ip"]].assign(bad=bad, k="in").rename(columns={"destination_ip": "a"})])
    n = n.groupby("a").agg(flows=("bad", "size"), malicious=("bad", "sum"))
    shown = set(e["source_ip"]) | set(e["destination_ip"])
    g = analysis.to_networkx(part.assign(flow_duration=0, total_length_of_fwd_packets=0))
    comm = {a: i for i, c in enumerate(analysis.communities(g)) for a in c} if g.number_of_nodes() < 6000 else {}
    return {
        "nodes": [{"id": a, "flows": int(r.flows), "malicious": int(r.malicious), "community": comm.get(a),
                   "in_degree": g.in_degree(a), "out_degree": g.out_degree(a)} for a, r in n.loc[sorted(shown)].iterrows()],
        "edges": [{"source": r.source_ip, "target": r.destination_ip, "flows": int(r.flows), "malicious": int(r.malicious),
                   "anomalies": int(r.anomalies), "max_score": float(r.max_score), "ports": int(r.ports)} for r in e.itertuples()],
        "total_edges": total, "stats": analysis.graph_stats(g), "patterns": analysis.suspicious_patterns(g)[:25],
    }


# ------------------------------------------------------------------ explanations
def methods_for(kind: str) -> list[str]:
    family = KINDS[kind][0]
    return (["graph", "attention"] if kind == "gat" else ["graph"]) if family == "gnn" else ["shap"]


def explain(db: Session, run_id: int, row: int, method: str) -> dict:
    run, out = load_run(db, run_id)
    if not 0 <= row < len(out):
        raise HTTPException(404, f"Run {run_id} has no flow {row}")
    rec = db.get(E.ModelRecord, run.model_id)
    if method not in methods_for(rec.kind):
        raise HTTPException(422, f"{rec.name} supports: {', '.join(methods_for(rec.kind))}")
    done = db.scalar(select(E.Explanation).where(E.Explanation.run_id == run_id, E.Explanation.row == row, E.Explanation.method == method))
    if done:
        return done.payload
    bundle, df = bundle_for(rec), D.load(run.dataset_id)
    window = np.flatnonzero(df["window"].to_numpy() == df["window"].iat[row])   # predictions only depend on this window
    part, pos = df.iloc[window].reset_index(drop=True), int(np.flatnonzero(window == row)[0])
    graph, x = build_graph(part), bundle.pre.transform(part)
    if method == "graph":
        payload = X.explain_gnn(bundle, graph, x, pos)
    elif method == "attention":
        payload = {"method": "GAT attention, last layer", "attention": X.attention(bundle, graph, x, pos), "caveat": X.CAVEAT}
    else:
        inp = bundle.tabular(part, graph, x)
        bg = inp[np.random.default_rng(0).choice(len(inp), min(200, len(inp)), replace=False)]
        v, base = X.shap_values(bundle, inp[[pos]], bg)
        payload = {"method": "SHAP", "unit": "probability" if bundle.kind == "random_forest" else "log-odds", "base_value": base,
                   "output": float(base + v[0].sum()), "features": X.top_contributions(bundle.input_names, v[0], inp[pos], 15), "caveat": X.CAVEAT}
    r, eng = out.iloc[row], anomaly_engine()
    ends = graph.edge_index[:, pos]
    flow = {c: float(part[c].iat[pos]) for c in ("flow_duration", "total_fwd_packets", "total_backward_packets", "total_length_of_fwd_packets",
                                                 "total_length_of_bwd_packets", "flow_bytes_s", "flow_packets_s") if c in part}
    payload["flow"] = {"row": row, "timestamp": str(r["timestamp"]), "source": r["source_ip"], "destination": r["destination_ip"],
                       "destination_port": int(r["destination_port"]), "protocol": int(r["protocol"]), "predicted_class": r["predicted_class"],
                       "score": float(r["score"]), "probability": float(r["probability"]), "threshold": run.threshold, "triage": r["triage"],
                       "true_label": r.get("true_label"), "features": flow}
    payload["structural_reasons"] = {"source": eng.structure.reasons(graph, ends[0]), "destination": eng.structure.reasons(graph, ends[1])}
    db.add(E.Explanation(run_id=run_id, row=row, method=method, payload=payload))
    db.commit()
    return payload
