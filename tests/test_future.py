"""Future-error: a deprecated package is flagged High only when used.

Registry lookups are stubbed to None (offline) so these tests never
touch the network; the deprecated-package decision comes from the
built-in known-deprecated list alone.
"""
from pathlib import Path

import pytest

from codescope import future, input as input_mod


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(future, "pypi_info", lambda pkg: None)
    monkeypatch.setattr(future, "npm_info", lambda pkg: None)


def _project(tmp_path: Path, manifest: str, code: dict):
    (tmp_path / "requirements.txt").write_text(manifest, encoding="utf-8")
    for name, text in code.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    return future.check_dependencies(tmp_path, files)


def test_deprecated_used_is_high(tmp_path):
    """nose listed AND imported -> one High F1 finding."""
    findings = _project(
        tmp_path, "nose==1.3.7\n",
        {"app.py": "import nose\n\nprint(nose.run)\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "High"
    assert "actually used" in f1[0].message


@pytest.mark.xfail(
    reason="BUG in future.py (not fixed here): is_used() searches every "
    "discovered file including requirements.txt itself, and its plain "
    "word-boundary fallback matches the package name in its own manifest "
    "line, so a listed-but-never-imported package is reported High "
    "('actually used') instead of Low. See future.py:229 (is_used) and "
    "future.py:423-425 (check_dependencies passes manifests in "
    "source_files). The 'listed but never imported' Low branch in "
    "_check_one is effectively unreachable.",
    strict=True,
)
def test_deprecated_listed_but_unused_is_only_low(tmp_path):
    """nose listed but never imported -> Low only, never High."""
    findings = _project(
        tmp_path, "nose==1.3.7\n",
        {"app.py": "def add(a, b):\n    return a + b\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "Low"
    assert "never imported" in f1[0].message


def test_pycrypto_used_is_high_via_alias(tmp_path):
    """pycrypto listed, imported as Crypto, and used -> High F1."""
    findings = _project(
        tmp_path, "pycrypto==2.6.1\n",
        {"app.py": "from Crypto.Cipher import AES\n\nprint(AES)\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "pycrypto" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "High"


def test_clean_dependency_has_no_finding(tmp_path):
    """A current, non-deprecated package with no registry data -> no F1."""
    findings = _project(
        tmp_path, "pytest==9.0.0\n",
        {"app.py": "import pytest\n"},
    )
    assert [f for f in findings if "pytest" in f.message] == []
