"""Paths shared by the PyPI training scripts. Set them in the environment (see README.md); nothing here is downloaded or run."""
import os, re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]                     # the AegisPilot checkout
GUARD_ML = ROOT / "guard" / "ml"                               # features are computed by the guard's own code
D = Path(os.environ.get("AEGIS_PYPI_DATA", str(ROOT.parent / "research" / "pypi-ml")))   # all data and output, outside the repository
OLD = Path(os.environ.get("AEGIS_OLD_BENCH", str(ROOT.parent / "research" / "b14")))    # an earlier benchmark (lists/), now training data
REPO = {"malregistry": Path(os.environ.get("AEGIS_MALREG", str(D / "malreg"))),
        "datadog": Path(os.environ.get("AEGIS_DATADOG", str(D / "datadog")))}
norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()
