"""CodeScope input stage — prepare a project working copy and discover files.

The user supplies a project as a GitHub repository URL or as a ZIP file.
This module fetches it into an isolated working copy and lists the source
files in it. The scanned code is only read, never executed.

See DESIGN.md for the module contract.
"""
from __future__ import annotations

import shutil
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

from .config import EXCLUDE_DIRS, MANIFEST_FILES, MAX_FILES, MAX_ZIP_MB, SOURCE_EXTENSIONS
from .vendored import is_vendored

# File types that are not in SOURCE_EXTENSIONS but that later stages need:
# *.sql for the database-table check (R8) and *.json for config keys (R7).
_EXTRA_EXTENSIONS = {".sql", ".json"}

_WORK_DIR_NAME = "work"


def _is_github_url(source: str) -> bool:
    """True if *source* looks like a GitHub URL (or any git URL)."""
    lowered = source.lower()
    return (
        lowered.startswith("https://github.com/")
        or lowered.startswith("http://github.com/")
        or lowered.startswith("git@github.com:")
        or lowered.endswith(".git")
    )


def _clone_github(url: str, work: Path) -> Path:
    """Clone *url* shallowly into *work* and return *work*.

    Uses ``git clone --depth 1`` only; no GitHub API is involved.
    Raises RuntimeError if git is missing or the clone fails.
    """
    if work.exists():
        shutil.rmtree(work)
    work.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(work)],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("git is not installed, cannot clone a GitHub URL") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"git clone timed out after {exc.timeout}s for {url}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        tail = detail[-1] if detail else "unknown error"
        raise RuntimeError(f"git clone failed for {url}: {tail}")
    return work


def _extract_zip(zip_path: Path, work: Path) -> Path:
    """Safely extract *zip_path* into *work* and return *work*.

    Guards: total size cap (MAX_ZIP_MB), file-count cap (MAX_FILES),
    zip-slip guard (no absolute paths, no ``..`` components), and no
    symlinks are extracted. Raises ValueError on any violation.
    """
    size_cap = MAX_ZIP_MB * 1024 * 1024
    if zip_path.stat().st_size > size_cap:
        raise ValueError(
            f"ZIP file is larger than the {MAX_ZIP_MB} MB limit: {zip_path}"
        )
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_FILES:
                raise ValueError(
                    f"ZIP contains {len(infos)} entries, over the "
                    f"{MAX_FILES} file limit"
                )
            total_uncompressed = sum(i.file_size for i in infos)
            if total_uncompressed > size_cap:
                raise ValueError(
                    f"ZIP uncompressed size exceeds the {MAX_ZIP_MB} MB limit"
                )
            for info in infos:
                name = info.filename
                # Zip entries always use forward slashes.
                posix = PurePosixPath(name)
                if posix.is_absolute() or ".." in posix.parts:
                    raise ValueError(f"ZIP entry escapes the folder: {name!r}")
                # Reject symlinks (Unix file type 0o120000 in external_attr).
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f"ZIP entry is a symlink, not extracted: {name!r}")
                target = (work / Path(*posix.parts)).resolve()
                if not str(target).startswith(str(work.resolve()) + "/") and target != work.resolve():
                    raise ValueError(f"ZIP entry escapes the folder: {name!r}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Not a valid ZIP file: {zip_path}") from exc
    return _strip_single_top_level_dir(work)


def _strip_single_top_level_dir(work: Path) -> Path:
    """If *work* holds exactly one directory and nothing else, move
    that directory's contents up into *work* and return *work*.

    GitHub's "Download ZIP" (and most zipped projects) wraps the
    project in one top-level folder, while a GitHub clone puts the
    files at the root. Without this, the same project scanned from
    the two inputs got different relative paths in its findings
    (``sample-deps/app.py`` vs ``app.py``) AND different tool
    results: Ruff's isort first-party detection is root-relative,
    so ``from clean import ...`` counted as first-party (correctly
    sorted, no I001) in the flat layout and third-party (unsorted,
    I001) in the nested one. Stripping the single wrapper makes a
    ZIP scan behave exactly like a clone. A zip with files at the
    root, or with several top-level entries, is left untouched.
    """
    try:
        children = [p for p in work.iterdir() if p.name != "__MACOSX"]
    except OSError:
        return work
    if len(children) != 1 or not children[0].is_dir():
        return work
    top = children[0]
    for child in sorted(top.iterdir()):
        shutil.move(str(child), str(work / child.name))
    try:
        top.rmdir()
    except OSError:
        pass
    return work


def prepare_source(source: str | Path, dest_dir: str | Path) -> Path:
    """Prepare a working copy of a project and return its path.

    *source* is a GitHub URL (cloned with ``git clone --depth 1``) or a
    path to a ``.zip`` file (extracted safely). The working copy lives at
    ``dest_dir/work``. Anything else raises ValueError. The original
    project is never modified and the scanned code is never executed.
    """
    dest = Path(dest_dir)
    work = dest / _WORK_DIR_NAME
    text = str(source)
    if _is_github_url(text):
        return _clone_github(text, work)
    path = Path(source)
    if path.suffix.lower() == ".zip":
        if not path.is_file():
            raise ValueError(f"ZIP file does not exist: {path}")
        return _extract_zip(path, work)
    raise ValueError(
        "source must be a GitHub URL or a .zip file path, got: "
        f"{text!r}"
    )


def _is_source_file(path: Path) -> bool:
    """True if *path* is a file the analyzer should look at."""
    if path.name in MANIFEST_FILES:
        return True
    suffix = path.suffix.lower()
    return suffix in SOURCE_EXTENSIONS or suffix in _EXTRA_EXTENSIONS


def discover_files(root: str | Path, include_vendored: bool = False,
                   profiler=None) -> list[Path]:
    """List the project's source files as paths relative to *root*.

    Walks the whole tree, skipping every directory in EXCLUDE_DIRS, and
    keeps source files (SOURCE_EXTENSIONS), dependency manifests
    (MANIFEST_FILES), plus ``*.sql`` and ``*.json`` files that the
    config-key (R7) and database-table (R8) rules need. Vendored /
    generated third-party files (``vendor/`` trees, a copied library
    like docopt.py, a generated file) are NOT the project's own code
    and are skipped — see codescope.vendored — unless
    *include_vendored* is True. The scanner passes the full list
    (vendored included) to the symbol table as ``all_files`` so B4's
    "does this module exist" check sees files that exist on disk
    even when no rule runs on them: excluding a vendored file from
    the rule run must not make an import of it read as missing.
    Returned paths are relative to *root*, in POSIX style, sorted
    for stable output.

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    accumulates a ``filtering`` bucket: the time spent in the
    vendored check per file, with an ``excluded`` count. Passing no
    profiler changes nothing about the listing.
    """
    import time as _time

    root = Path(root)
    found: list[Path] = []
    excluded = 0
    for dirpath, dirnames, filenames in _walk(root):
        for name in filenames:
            candidate = Path(dirpath) / name
            if _is_source_file(candidate):
                rel = candidate.relative_to(root)
                if not include_vendored:
                    if profiler is None:
                        if is_vendored(root, rel):
                            continue
                    else:
                        _t0 = _time.monotonic()
                        vendored = is_vendored(root, rel)
                        profiler.add("filtering",
                                     (_time.monotonic() - _t0) * 1000.0,
                                     files=1)
                        if vendored:
                            excluded += 1
                            continue
                found.append(rel)
    found.sort(key=lambda p: p.as_posix())
    if profiler is not None:
        profiler.add("filtering", 0.0, excluded=excluded)
    return found


def _walk(root: Path):
    """os.walk wrapper that prunes EXCLUDE_DIRS in place."""
    import os

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        filenames.sort()
        yield dirpath, dirnames, filenames


__all__ = ["prepare_source", "discover_files"]
