"""Run the experiment matrix. Finished runs are skipped, so it can be interrupted and resumed."""
import argparse
import json
import time

import _path  # noqa: F401
import numpy as np

from graphguard import config
from graphguard.data import dataset
from graphguard.graph.builder import build_graph, split_attacker
from graphguard.evaluation import metrics as M
from graphguard.models.bundle import KINDS
from graphguard.training.experiment import Context, latency, run

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--config", default="default")
p.add_argument("--models", nargs="*", default=["attacker_ip_rule", *KINDS])
p.add_argument("--protocols", nargs="*")
p.add_argument("--seeds", nargs="*", type=int)
p.add_argument("--task", choices=["binary", "multiclass"], default="binary")
p.add_argument("--force", action="store_true")
a = p.parse_args()

cfg = config.load_config(a.config)
runs, preds = config.RESULTS / "runs", config.RESULTS / "predictions"
runs.mkdir(parents=True, exist_ok=True), preds.mkdir(exist_ok=True)
df = dataset.load()
graph = build_graph(df)
sha = dataset.manifest()["processed_sha256"]
stress = {}
protocols = a.protocols or (cfg["protocols"] if a.task == "binary" else ["temporal"])
for protocol in protocols:
    for seed in a.seeds if a.seeds is not None else cfg["seeds"]:
        todo = [m for m in a.models if a.force or not (runs / f"{a.task}__{protocol}__{m}__{seed}.json").exists()]
        if not todo:
            continue
        ctx = Context(df, protocol, seed, cfg, graph)
        for kind in todo:
            if a.task == "multiclass" and kind == "attacker_ip_rule":
                continue
            res, bundle, score = run(ctx, kind, a.task)
            res["dataset_sha256"], res["config"] = sha, a.config
            if bundle and a.task == "binary" and protocol != "random":
                # identity-splitting stress test: same flows, attacker spread over k addresses
                res["attacker_split"] = {}
                thr, te = bundle.meta["threshold"], ctx.te_s
                uses_graph = bundle.family == "gnn" or bundle.uses_context
                for k in (1, 4, 16, 64, 256):
                    s = score   # flow-only models cannot see addresses, so their output is unchanged by definition
                    if uses_graph and k > 1:
                        if (k, seed) not in stress:
                            stress[k, seed] = build_graph(split_attacker(df, k, seed))
                        s = 1 - bundle.raw(df, stress[k, seed], ctx.x)[:, 0]
                    m = M.binary_metrics(ctx.y[te], s[te], thr)
                    res["attacker_split"][k] = {n: m[n] for n in ("recall", "macro_f1", "pr_auc", "fpr")}
            if bundle:
                res["latency"] = latency(bundle, df)
            if seed == 0:
                np.savez_compressed(preds / f"{a.task}__{protocol}__{kind}.npz", row=np.flatnonzero(ctx.te_s).astype("int32"),
                                    score=score[ctx.te_s].astype("float32"))
                if bundle and protocol == "temporal":
                    bundle.meta.update(protocol=protocol, seed=seed, dataset_sha256=sha, trained_at=time.strftime("%Y-%m-%dT%H:%M:%S"),
                                       params=res["params"], metrics={k: v for k, v in res["test"].items() if k != "confusion"},
                                       n_train=ctx.summary["train"]["flows"])
                    bundle.save(config.ARTIFACTS / f"{kind}_{a.task}")
            (runs / f"{a.task}__{protocol}__{kind}__{seed}.json").write_text(json.dumps(res))
            t = res["test"]
            print(f"{a.task} {protocol:18s} s{seed} {kind:16s} macroF1={t['macro_f1']:.4f} PR-AUC={t['pr_auc'] or 0:.4f} "
                  f"R={t['recall']:.4f} FPR={t['fpr']:.4f} {res['train_seconds']:.0f}s", flush=True)
        stress.clear()
