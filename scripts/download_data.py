"""Fetch the CIC-IDS2017 files that have a public GitHub mirror, then verify all files present.

The official source is https://www.unb.ca/cic/datasets/ids-2017.html (registration form, file
GeneratedLabelledFlows.zip). Mirrors are third-party copies: a file is kept only if its SHA-256 is in
configs/dataset_manifest.json.
"""
import argparse
import json
import subprocess
import tempfile

import _path  # noqa: F401

from graphguard import config
from graphguard.data.ingest import sha256

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--check", action="store_true", help="only verify files that are already present")
a = p.parse_args()
man = json.loads((config.ROOT / "configs" / "dataset_manifest.json").read_text())["files"]
config.RAW.mkdir(parents=True, exist_ok=True)
bad = 0
for name, entry in man.items():
    target, mirror = config.RAW / name, entry.get("mirror")
    if not target.exists() and mirror and not a.check:
        print("downloading", name, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            git = ["git", "-C", tmp]
            subprocess.run([*git, "init", "-q"], check=True)
            subprocess.run([*git, "fetch", "-q", "--depth", "1", "--filter=blob:none", mirror["repo"], mirror["commit"]], check=True)
            subprocess.run([*git, "remote", "add", "origin", mirror["repo"]], check=True)
            subprocess.run([*git, "config", "remote.origin.promisor", "true"], check=True)
            with open(target, "wb") as fh:
                subprocess.run([*git, "cat-file", "blob", f"{mirror['commit']}:{mirror['path']}"], stdout=fh, check=True)
    if not target.exists():
        print(f"{'missing':10s}{name}" + ("" if mirror else "  (no mirror: get it from the official page)"))
        continue
    note = entry["accepted_sha256"].get(sha256(target))
    print(f"{'verified' if note else 'REJECTED':10s}{name}  {note or 'unknown SHA-256'}")
    if not note:
        bad += 1
        target.rename(target.with_suffix(".rejected"))
raise SystemExit(bad)
