# Pytest regression coverage for input. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Input safety: zip-slip is rejected, excluded dirs are skipped."""
import zipfile
from pathlib import Path

import pytest

from codescope import input as input_mod


# Run the case in a disposable directory to isolate filesystem state.
def test_zip_slip_rejected(tmp_path):
    """A ZIP entry escaping the folder (../evil.py) raises ValueError."""
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../evil.py", "print('escaped')\n")
        zf.writestr("good.py", "x = 1\n")
    with pytest.raises(ValueError, match="escapes"):
        input_mod.prepare_source(zip_path, tmp_path / "dest")
    assert not (tmp_path / "evil.py").exists()


# Run the case in a disposable directory to isolate filesystem state.
def test_zip_symlink_rejected(tmp_path):
    """A ZIP entry that is a symlink is rejected, not extracted."""
    zip_path = tmp_path / "link.zip"
    info = zipfile.ZipInfo("link.py")
    info.external_attr = 0o120777 << 16  # symlink file type
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(info, "good.py")
    with pytest.raises(ValueError, match="symlink"):
        input_mod.prepare_source(zip_path, tmp_path / "dest")


# Run the case in a disposable directory to isolate filesystem state.
def test_good_zip_extracts(tmp_path):
    """A normal ZIP extracts to <dest>/work and is discoverable."""
    zip_path = tmp_path / "good.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("main.py", "x = 1\n")
    work = input_mod.prepare_source(zip_path, tmp_path / "dest")
    assert work == tmp_path / "dest" / "work"
    assert (work / "main.py").is_file()


# Run the case in a disposable directory to isolate filesystem state.
def test_excluded_dirs_skipped(tmp_path):
    """discover_files skips node_modules, .venv, __pycache__, .git."""
    for rel in [
        "main.py",
        "node_modules/dep/index.js",
        ".venv/lib/code.py",
        "__pycache__/main.pyc",
        ".git/config",
        "src/util.py",
    ]:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n", encoding="utf-8")
    found = {p.as_posix() for p in input_mod.discover_files(tmp_path)}
    assert found == {"main.py", "src/util.py"}, f"unexpected files: {found}"


# Run the case in a disposable directory to isolate filesystem state.
def test_non_zip_non_url_rejected(tmp_path):
    """prepare_source rejects a plain .txt path (not a URL or ZIP)."""
    txt = tmp_path / "notes.txt"
    txt.write_text("hello\n", encoding="utf-8")
    with pytest.raises(ValueError, match="GitHub URL or a .zip"):
        input_mod.prepare_source(txt, tmp_path / "dest")


# Run the case in a disposable directory to isolate filesystem state.
def test_kotlin_and_swift_files_discovered(tmp_path):
    """discover_files includes Kotlin/Swift/Scala sources: before the
    2026-12-01 fix a Kotlin project scanned 0 files and reported
    "done" (turbine), because .kt was not a source extension."""
    for rel in ["src/Main.kt", "src/App.kts", "src/View.swift",
                "src/Thing.scala", "src/notes.txt"]:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n", encoding="utf-8")
    found = {p.as_posix() for p in input_mod.discover_files(tmp_path)}
    assert found == {"src/Main.kt", "src/App.kts", "src/View.swift",
                     "src/Thing.scala"}, f"unexpected files: {found}"


# Run the case in a disposable directory to isolate filesystem state.
def test_zip_single_top_level_dir_is_stripped(tmp_path):
    """A ZIP whose files sit under one top-level folder (GitHub's
    "Download ZIP" layout) extracts to the same layout as a clone:
    the files land at <dest>/work, not <dest>/work/<folder>. Without
    this the same project got different finding paths and different
    Ruff isort results depending on how it was zipped."""
    zip_path = tmp_path / "wrapped.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("myproj/main.py", "x = 1\n")
        zf.writestr("myproj/sub/util.py", "y = 2\n")
    work = input_mod.prepare_source(zip_path, tmp_path / "dest")
    assert (work / "main.py").is_file()
    assert (work / "sub" / "util.py").is_file()
    assert not (work / "myproj").exists()


# Run the case in a disposable directory to isolate filesystem state.
def test_zip_flat_and_multi_top_level_untouched(tmp_path):
    """A flat ZIP (files at the root) and a ZIP with several
    top-level entries are left exactly as extracted."""
    flat = tmp_path / "flat.zip"
    with zipfile.ZipFile(flat, "w") as zf:
        zf.writestr("main.py", "x = 1\n")
    work = input_mod.prepare_source(flat, tmp_path / "dest1")
    assert (work / "main.py").is_file()

    multi = tmp_path / "multi.zip"
    with zipfile.ZipFile(multi, "w") as zf:
        zf.writestr("a/main.py", "x = 1\n")
        zf.writestr("b/other.py", "y = 2\n")
    work = input_mod.prepare_source(multi, tmp_path / "dest2")
    assert (work / "a" / "main.py").is_file()
    assert (work / "b" / "other.py").is_file()
