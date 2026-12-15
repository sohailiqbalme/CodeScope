# Pytest setup for the suite. Exposes sample paths and verifies required binaries using tools.py
# before full-scan assertions.
"""Pytest config for CodeScope Wave 5 tests.

Makes the repo root importable so `import codescope` works no matter
where pytest is launched from, and exposes the samples directory.
"""
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SAMPLES_DIR = REPO_ROOT / "samples"


# Called by pytest fixture injection. Returns None.
@pytest.fixture(scope="module")
def require_all_tools():
    """Fail fast with a clear message when an external tool is missing.

    The 8 core tools live outside the repo (system PATH + venv), so a
    VM replacement silently wipes 5 of them (trivy, gitleaks, biome,
    jscpd, osv-scanner) and full-scan tests then fail with confusing
    finding-count mismatches instead of naming the real problem
    (2026-12-02: all 4 full-scan tests failed that way). This fixture
    checks the exact binary resolution the scanner uses and names the
    missing tools + the reinstall script, so the next wipe is a
    one-line diagnosis instead of a debugging session. It is applied
    only to tests that assert absolute finding counts from a full
    scan; unit tests that do not need the tools are unaffected.
    """
    from codescope import tools

    missing = [k for k in tools.TOOL_KEYS
               if tools._resolve_binary(k) is None]
    if missing:
        pytest.fail(
            "missing external tools: " + ", ".join(missing) +
            " — reinstall the pinned versions with "
            "~/workspace/repro/install-tools.sh (see SETUP.md: "
            "tools vanish on VM replacement)")

