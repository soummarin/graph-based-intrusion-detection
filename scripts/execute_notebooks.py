"""Execute notebooks 00-09 in order, in place. Usage: python scripts/execute_notebooks.py [prefix ...]"""
import sys
import time

import _path  # noqa: F401
import nbformat
from nbclient import NotebookClient

from graphguard import config

folder, failed = config.ROOT / "notebooks", 0
for path in sorted(folder.glob("*.ipynb")):
    if len(sys.argv) > 1 and not path.name.startswith(tuple(sys.argv[1:])):
        continue
    nb, t0 = nbformat.read(path, 4), time.time()
    try:
        NotebookClient(nb, timeout=3600, kernel_name="python3", resources={"metadata": {"path": str(folder)}}).execute()
        print(f"ok      {path.name}  {time.time() - t0:.0f} s", flush=True)
    except Exception as e:
        failed += 1
        print(f"FAILED  {path.name}: {str(e)[-1500:]}", flush=True)
    nbformat.write(nb, path)
raise SystemExit(failed)
