"""Pytest config for CodeScope Wave 5 tests.

Makes the repo root importable so `import codescope` works no matter
where pytest is launched from, and exposes the samples directory.
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SAMPLES_DIR = REPO_ROOT / "samples"
