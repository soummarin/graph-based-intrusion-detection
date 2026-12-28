"""Paths, experiment configuration and seeding."""
from __future__ import annotations

import os
import random
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(os.environ.get("GRAPHGUARD_ROOT", Path(__file__).resolve().parents[2]))
RAW = ROOT / "datasets" / "raw" / "cicids2017"
PROCESSED = ROOT / "datasets" / "processed"
ARTIFACTS = ROOT / "artifacts"
RESULTS = ROOT / "results"
FIGURES = RESULTS / "figures"


def load_config(name: str = "default") -> dict:
    path = Path(name)
    if not path.exists():
        path = ROOT / "configs" / f"{name}.yaml"
    return yaml.safe_load(path.read_text())


def seed_everything(seed: int) -> None:
    import torch

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def device():
    import torch

    return torch.device("cuda" if torch.cuda.is_available() else "cpu")
