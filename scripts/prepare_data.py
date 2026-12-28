"""Validate raw CSVs and build datasets/processed/cicids2017.parquet."""
import argparse
import json

import _path  # noqa: F401

from graphguard import config
from graphguard.data import dataset

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--config", default="default")
p.add_argument("--no-verify", action="store_true", help="accept files whose SHA-256 is not in the manifest")
a = p.parse_args()
print(json.dumps(dataset.build(config.load_config(a.config), verify=not a.no_verify), indent=2))
