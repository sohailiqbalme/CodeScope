"""Input safety: zip-slip is rejected, excluded dirs are skipped."""
import zipfile
from pathlib import Path

import pytest

from codescope import input as input_mod


def test_zip_slip_rejected(tmp_path):
    """A ZIP entry escaping the folder (../evil.py) raises ValueError."""
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../evil.py", "print('escaped')\n")
        zf.writestr("good.py", "x = 1\n")
    with pytest.raises(ValueError, match="escapes"):
        input_mod.prepare_source(zip_path, tmp_path / "dest")
    assert not (tmp_path / "evil.py").exists()


def test_zip_symlink_rejected(tmp_path):
    """A ZIP entry that is a symlink is rejected, not extracted."""
    zip_path = tmp_path / "link.zip"
    info = zipfile.ZipInfo("link.py")
    info.external_attr = 0o120777 << 16  # symlink file type
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(info, "good.py")
    with pytest.raises(ValueError, match="symlink"):
        input_mod.prepare_source(zip_path, tmp_path / "dest")


def test_good_zip_extracts(tmp_path):
    """A normal ZIP extracts to <dest>/work and is discoverable."""
    zip_path = tmp_path / "good.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("main.py", "x = 1\n")
    work = input_mod.prepare_source(zip_path, tmp_path / "dest")
    assert work == tmp_path / "dest" / "work"
    assert (work / "main.py").is_file()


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


def test_non_zip_non_url_rejected(tmp_path):
    """prepare_source rejects a plain .txt path (not a URL or ZIP)."""
    txt = tmp_path / "notes.txt"
    txt.write_text("hello\n", encoding="utf-8")
    with pytest.raises(ValueError, match="GitHub URL or a .zip"):
        input_mod.prepare_source(txt, tmp_path / "dest")
