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


def test_manifest_in_subdirectory_is_found(tmp_path):
    """F1: a manifest one folder down (a ZIP scan extracts to
    <work>/<project>/, so requirements.txt is
    'sample-deps/requirements.txt') must still be found — the old
    root-only lookup silently reported no dependencies at all in a
    zipped project. The finding points at the manifest's real path."""
    (tmp_path / "sub").mkdir(exist_ok=True)
    (tmp_path / "sub" / "requirements.txt").write_text("nose==1.3.7\n", encoding="utf-8")
    (tmp_path / "sub" / "app.py").write_text("import nose\n\nprint(nose.run)\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1, f"expected one nose F1, got {findings}"
    assert f1[0].severity == "High"
    assert f1[0].file == "sub/requirements.txt", f"F1 points at {f1[0].file}"
