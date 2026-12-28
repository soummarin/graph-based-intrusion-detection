"""Load saved experiment runs as tables and draw the shared figures."""
from __future__ import annotations

import json

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .. import config
from ..models.bundle import DISPLAY

COLORS = ["#2a7fb5", "#d4532f", "#7762d9", "#8a7710", "#b14a8a"]
ORDER = ["attacker_ip_rule", "logreg", "random_forest", "xgboost", "mlp", "xgboost_graph", "mlp_graph", "gcn", "sage", "gat"]
PROTOCOLS = {"random": "Random minutes", "temporal": "Later in time", "unseen_dos_ddos": "Unseen DDoS",
             "unseen_port_scan": "Unseen port scan", "unseen_web_attack": "Unseen web attack"}


def model_color(kind: str) -> str:
    """Colour encodes the information a model receives, not its rank."""
    if kind == "attacker_ip_rule":
        return "#6b7780"
    return COLORS[1] if kind in ("gcn", "sage", "gat") else COLORS[2] if kind.endswith("_graph") else COLORS[0]


def style():
    plt.rcParams.update({"figure.dpi": 110, "font.size": 10, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                         "grid.color": "#e3e7ea", "axes.axisbelow": True, "axes.edgecolor": "#9aa5ad", "axes.titlelocation": "left",
                         "axes.titleweight": "bold", "figure.constrained_layout.use": True, "axes.prop_cycle": plt.cycler(color=COLORS)})


def save(fig, name: str):
    config.FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(config.FIGURES / f"{name}.png", dpi=140)


def load_runs(task: str = "binary") -> list[dict]:
    runs = [json.loads(p.read_text()) for p in sorted((config.RESULTS / "runs").glob(f"{task}__*.json"))]
    if not runs:
        raise FileNotFoundError("No results. Run: python scripts/run_experiments.py")
    return runs


def table(task: str = "binary", section: str = "test") -> pd.DataFrame:
    """One row per run."""
    rows = []
    for r in load_runs(task):
        m = r["multiclass"] if task == "multiclass" and section == "test" else r[section]
        rows.append({"model": r["model"], "protocol": r["protocol"], "seed": r["seed"],
                     **{k: v for k, v in m.items() if np.isscalar(v) or v is None}, "train_seconds": r["train_seconds"],
                     **r.get("latency", {})})
    return pd.DataFrame(rows)


def mean_range(df: pd.DataFrame, metric: str, digits: int = 3) -> pd.DataFrame:
    """Models x protocols, 'mean (min-max)' over seeds."""
    g = df.groupby(["model", "protocol"])[metric].agg(["mean", "min", "max"])
    text = g.apply(lambda r: "n/a" if pd.isna(r["mean"]) else f"{r['mean']:.{digits}f}" + (f" ({r['min']:.{digits}f}-{r['max']:.{digits}f})" if r["max"] - r["min"] >= 0.5 * 10**-digits else ""), axis=1)
    out = text.unstack("protocol")
    out = out.reindex([m for m in ORDER if m in out.index])[[p for p in PROTOCOLS if p in out.columns]]
    return out.rename(index=DISPLAY, columns=PROTOCOLS).rename_axis(index=None, columns=None)


def dots(df: pd.DataFrame, metric: str, title: str, xlim=(-0.02, 1.02)):
    """Mean and seed range for every model, one panel per protocol."""
    ps = [p for p in PROTOCOLS if p in set(df["protocol"])]
    models = [m for m in ORDER if m in set(df["model"])][::-1]
    fig, axes = plt.subplots(1, len(ps), figsize=(3.0 * len(ps) + 1.2, 3.9), sharey=True, squeeze=False)
    for ax, p in zip(axes[0], ps):
        for i, m in enumerate(models):
            v = df[(df["protocol"] == p) & (df["model"] == m)][metric].dropna()
            if len(v):
                ax.plot([v.min(), v.max()], [i, i], color=model_color(m), lw=2)
                ax.plot(v.mean(), i, "o", color=model_color(m), ms=7)
        ax.set(title=PROTOCOLS[p], xlim=xlim, yticks=range(len(models)), yticklabels=[DISPLAY[m] for m in models])
    fig.suptitle(title, x=0.01, ha="left", fontweight="bold")
    handles = [plt.Line2D([], [], marker="o", ls="", color=c) for c in (COLORS[0], COLORS[2], COLORS[1], "#6b7780")]
    fig.legend(handles, ["Flow features only", "Tabular + graph features", "Graph neural network", "Shortcut control"], loc="outside lower center", ncols=4, frameon=False)
    return fig


def confusion(ax, matrix, classes, title):
    m = np.asarray(matrix)
    share = m / np.maximum(m.sum(1, keepdims=True), 1)
    ax.imshow(share, cmap="Blues", vmin=0, vmax=1)
    for i in range(len(m)):
        for j in range(len(m)):
            ax.text(j, i, f"{m[i, j]:,}", ha="center", va="center", fontsize=8, color="white" if share[i, j] > 0.55 else "black")
    ax.set(title=title, xticks=range(len(classes)), yticks=range(len(classes)), xlabel="Predicted", ylabel="Actual")
    ax.set_xticklabels(classes, rotation=25, ha="right")
    ax.set_yticklabels(classes)
    ax.grid(False)
