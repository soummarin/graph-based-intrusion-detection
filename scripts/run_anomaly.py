"""Evaluate the unsupervised detectors on the temporal protocol and save the fitted engine."""
import json

import _path  # noqa: F401
import numpy as np

from graphguard import config
from graphguard.anomaly.detectors import AnomalyEngine
from graphguard.data import dataset
from graphguard.evaluation import metrics as M
from graphguard.training.experiment import Context

cfg = config.load_config()
df = dataset.load()
out = {}
for seed in cfg["seeds"]:
    ctx = Context(df, "temporal", seed, cfg)
    k = ctx.te_s
    # A benign flow inside an attacked minute touches nodes whose degree is inflated by the attack, so the
    # clean reference uses only training minutes that contain no attack at all.
    attacked = np.unique(ctx.graph.edge_window[ctx.y == 1])
    quiet = ctx.tr & ~np.isin(ctx.graph.edge_window, attacked)
    for ref, rows in {"attack_free_reference": quiet, "contaminated_reference": ctx.tr}.items():
        eng = AnomalyEngine(quantile=0.99).fit(df, ctx.pre, ctx.graph, rows, seed)
        s = eng.scores(df, ctx.graph, ctx.x)
        for name, v in s.items():
            m = M.binary_metrics(ctx.y[k], v[k], eng.thresholds[name])
            for meaningless in ("brier", "ece"):   # scores are not probabilities
                m.pop(meaningless)
            m["reference_flows"] = int(rows.sum())
            m["recall_at_fpr_1%"], m["recall_at_fpr_5%"] = (M.recall_at_fpr(ctx.y[k], v[k], f) for f in (0.01, 0.05))
            m["family_recall"] = M.family_recall(ctx.fam[k], ctx.y[k], v[k], eng.thresholds[name])
            out.setdefault(ref, {}).setdefault(name, []).append(m)
            if seed == 0:
                print(ref, name, {q: round(m[q], 4) for q in ("pr_auc", "roc_auc", "recall", "fpr", "precision", "recall_at_fpr_1%", "recall_at_fpr_5%")}, {f: round(r["recall"], 3) for f, r in m["family_recall"].items()}, flush=True)
        if seed == 0 and ref == "attack_free_reference":
            eng.save(config.ARTIFACTS / "anomaly_engine")
            np.savez_compressed(config.RESULTS / "predictions" / "anomaly__temporal.npz", row=np.flatnonzero(k).astype("int32"),
                                **{n: v[k].astype("float32") for n, v in s.items()})
(config.RESULTS / "anomaly.json").write_text(json.dumps(out))
