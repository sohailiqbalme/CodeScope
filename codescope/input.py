# Prepares Git or ZIP input and classifies project paths. Scanner consumes the inventory after
# exclusions and vendored-file checks.
"""CodeScope input stage — prepare a project working copy and discover files.

The user supplies a project as a GitHub repository URL or as a ZIP file.
This module fetches it into an isolated working copy and lists the source
files in it. The scanned code is only read, never executed.

See DESIGN.md for the module contract.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .config import EXCLUDE_DIRS, MANIFEST_FILES, MAX_FILES, MAX_ZIP_MB, SOURCE_EXTENSIONS
from .vendored import VENDORED_DIRS, is_vendored

# File types that are not in SOURCE_EXTENSIONS but that later stages need:
# *.sql for the database-table check (R8) and *.json for config keys (R7).
_EXTRA_EXTENSIONS = {".sql", ".json"}

_WORK_DIR_NAME = "work"

# How much of a file's head the file guards read (binary / generated /
# minified / UTF-8 classification). Small on purpose: the scan context
# reads the whole file right after, so this only warms the page cache.
_HEAD_BYTES = 8192

# Skipped-file records are kept for diagnosis, but a project with a
# huge asset tree must not grow an unbounded list: keep the first N
# entries in full; the per-reason counts in DiscoveryResult are
# always complete.
_MAX_SKIPPED_RECORDS = 10_000


# Called by prepare_source. Inputs: source. Returns bool.
def _is_github_url(source: str) -> bool:
    """True if *source* looks like a GitHub URL (or any git URL)."""
    lowered = source.lower()
    return (
        lowered.startswith("https://github.com/")
        or lowered.startswith("http://github.com/")
        or lowered.startswith("git@github.com:")
        or lowered.endswith(".git")
    )


# Called by prepare_source. Inputs: url, work. Returns Path. Removes staged data and starts a
# process. Raises RuntimeError.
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


# Called by prepare_source. Inputs: zip_path, work. Returns Path. Removes staged data. Raises
# ValueError.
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
                # Compare resolved path components across Windows and POSIX separators before
                # creating anything outside the staging root.
                if not target.is_relative_to(work.resolve()):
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


# Called by _extract_zip. Inputs: work. Returns Path.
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


# Inputs: source, dest_dir. Returns Path. Raises ValueError.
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


# Called by discover_project. Inputs: path. Returns bool.
def _is_source_file(path: Path) -> bool:
    """True if *path* is a file the analyzer should look at."""
    if path.name in MANIFEST_FILES:
        return True
    suffix = path.suffix.lower()
    return suffix in SOURCE_EXTENSIONS or suffix in _EXTRA_EXTENSIONS


# Classify a relative path for parser dispatch or leave non-source inputs unclassified.
# Called by discover_project. Inputs: rel. Returns str | None.
def _language_for(rel: str) -> str | None:
    """Language name for a relative path, or None when unknown."""
    suffix = Path(rel).suffix.lower()
    return SOURCE_EXTENSIONS.get(suffix)


# Fields: rel, reason, detail.
# Used by _skip.
@dataclass
class SkippedFile:
    """One file or directory discovery skipped, and the exact reason.

    ``reason`` is machine-readable (``excluded_dir:node_modules``,
    ``unsupported_extension:.md``, ``vendored:path``,
    ``vendored:header-or-copyright``, ``symlink_dir``,
    ``symlink_outside_root``, ``unreadable``); ``detail`` adds the
    human-readable bit (e.g. the vendored directory name).
    """

    rel: str
    reason: str
    detail: str = ""


# Fields: files, all_files, total_files, manifests, skipped, skipped_counts, classifications.
# Used by discover_project.
@dataclass
class DiscoveryResult:
    """Everything one single-pass traversal of the working copy finds.

    - ``files``: the rule-run list (source + manifest files, vendored
      files excluded) — what the own rules analyse.
    - ``all_files``: the same listing with vendored files included —
      only B4's "does this module exist" check reads it.
    - ``total_files``: every file in the working copy except
      EXCLUDE_DIRS — the file universe the external tools can report
      on (the ``files_total`` number).
    - ``manifests``: manifest files found at any depth (relative
      paths), so the dependency stage does not re-walk the tree.
    - ``skipped``: the first ``_MAX_SKIPPED_RECORDS`` skipped files /
      dirs with their exact exclusion reason; ``skipped_counts`` is
      the complete per-reason count (never truncated).
    - ``classifications``: per source file, the file guards' verdict
      (size, language, binary / generated / minified / UTF-8). The
      guards CLASSIFY only — they never exclude a file from the scan
      (a large, generated or minified source file is still scanned;
      speed is the fix, not size limits).
    """

    files: list[Path] = field(default_factory=list)
    all_files: list[Path] = field(default_factory=list)
    total_files: int = 0
    manifests: list[Path] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    skipped_counts: dict[str, int] = field(default_factory=dict)
    classifications: dict[str, dict] = field(default_factory=dict)


# Called by discover_project. Inputs: head. Returns dict.
def _classify_head(head: bytes) -> dict:
    """File-guard verdicts from a file's first bytes (no exclusion).

    Binary = a NUL byte in the head; generated = a generator marker
    in the head's text; minified = one very long line with almost no
    newlines (bundled JS/CSS); utf8_ok = the head decodes as UTF-8.
    These are diagnostics for the later cache / reporting work — a
    file flagged here is still scanned.
    """
    is_binary = b"\x00" in head
    try:
        head.decode("utf-8")
        utf8_ok = True
    except UnicodeDecodeError:
        utf8_ok = False
    text = head.decode("utf-8", errors="replace")
    lowered = text[:2048].lower()
    is_generated = any(
        marker in lowered
        for marker in (
            "generated by", "auto-generated", "do not edit",
            "this file was generated", "this file is generated",
        )
    )
    lines = text.splitlines()
    longest = max((len(line) for line in lines), default=0)
    is_minified = longest > 2000 and len(lines) < 5
    return {
        "is_binary": is_binary,
        "is_generated": is_generated,
        "is_minified": is_minified,
        "utf8_ok": utf8_ok,
    }


# Called by discover_files. Inputs: root, profiler. Returns DiscoveryResult.
def discover_project(root: str | Path, profiler=None) -> DiscoveryResult:
    """One single-pass traversal of the working copy.

    Replaces the three separate walks the scanner used to do
    (rule files, vendored-included files, count-all-files): one
    ``os.scandir`` recursion collects the rule-run list, the
    vendored-included list, the total file count and the manifest
    list in a single pass. Excluded directories (``EXCLUDE_DIRS``)
    are pruned BEFORE descending into them, symlinked directories
    are never descended into (no symlink loops), and a symlinked
    file pointing outside the working copy is skipped, not followed.

    Relative paths are built as strings while walking (no repeated
    ``Path`` allocations or ``relative_to`` calls); the result lists
    are sorted by POSIX path, exactly as the old ``os.walk`` version
    returned them.

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    accumulates a ``filtering`` bucket: the time spent in the
    vendored check per file, with an ``excluded`` count. Passing no
    profiler changes nothing about the listing.
    """
    root = Path(root)
    root_str = os.fspath(root)
    result = DiscoveryResult()
    skipped_counts: Counter = Counter()
    try:
        root_resolved = os.path.realpath(root_str)
    except OSError:
        root_resolved = root_str

    # Record why discovery omitted this path even when the detailed skip list reaches its cap.
    # Called by discover_project. Inputs: rel, reason, detail. Returns None.
    def _skip(rel: str, reason: str, detail: str = "") -> None:
        skipped_counts[reason] += 1
        if len(result.skipped) < _MAX_SKIPPED_RECORDS:
            result.skipped.append(SkippedFile(rel, reason, detail))

    # Iterative stack (no recursion limit on deep trees). Each entry
    # is (absolute dir path, relative POSIX prefix ending in "/" or "").
    stack: list[tuple[str, str]] = [(root_str, "")]
    while stack:
        dirpath, prefix = stack.pop()
        try:
            with os.scandir(dirpath) as entries:
                listing = sorted(entries, key=lambda e: e.name)
        except OSError:
            continue
        for entry in listing:
            name = entry.name
            rel = f"{prefix}{name}"
            try:
                is_symlink = entry.is_symlink()
            except OSError:
                _skip(rel, "unreadable")
                continue
            if is_symlink:
                # Symlinks are resolved, never followed blindly: a
                # link to a directory is never descended into (no
                # loops, no escapes), a link outside the working
                # copy is skipped, and a link to a file inside the
                # copy is treated as that file.
                try:
                    target = os.path.realpath(entry.path)
                except OSError:
                    _skip(rel, "unreadable")
                    continue
                if os.path.commonpath([target, root_resolved]) != root_resolved:
                    _skip(rel, "symlink_outside_root")
                    continue
                if not os.path.exists(target):
                    _skip(rel, "symlink_broken")
                    continue
                if os.path.isdir(target):
                    _skip(rel + "/", "symlink_dir")
                    continue
                # A file symlink inside the copy: fall through to
                # the file handling below.
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                _skip(rel, "unreadable")
                continue
            if is_dir:
                if name in EXCLUDE_DIRS:
                    _skip(rel + "/", f"excluded_dir:{name}")
                    continue
                stack.append((os.path.join(dirpath, name), rel + "/"))
                continue
            # A file (or a symlink to one, vetted above).
            try:
                if not entry.is_file(follow_symlinks=True):
                    continue
            except OSError:
                _skip(rel, "unreadable")
                continue
            result.total_files += 1
            if name in MANIFEST_FILES or name == ".python-version":
                # Dependency manifests plus the runtime-version marker
                # the EOL check reads — both come from this one pass so
                # the dependency stage never re-walks the tree.
                result.manifests.append(Path(rel))
            if not _is_source_file(Path(rel)):
                _skip(rel, f"unsupported_extension:{Path(rel).suffix.lower() or 'none'}")
                continue
            # File guards: classify, never exclude (see DiscoveryResult).
            try:
                size = entry.stat(follow_symlinks=True).st_size
            except OSError:
                size = 0
            try:
                with open(entry.path, "rb") as fh:
                    head = fh.read(_HEAD_BYTES)
                guards = _classify_head(head)
            except OSError:
                guards = {"is_binary": False, "is_generated": False,
                          "is_minified": False, "utf8_ok": False}
            guards["size_bytes"] = size
            guards["language"] = _language_for(rel)
            result.classifications[rel] = guards
            result.all_files.append(Path(rel))
            if profiler is None:
                if is_vendored(root, rel):
                    _skip(rel, "vendored:path"
                          if any(p in VENDORED_DIRS for p in Path(rel).parts)
                          else "vendored:header-or-copyright")
                    continue
            else:
                _t0 = time.monotonic()
                vendored = is_vendored(root, rel)
                profiler.add("filtering",
                             (time.monotonic() - _t0) * 1000.0, files=1)
                if vendored:
                    _skip(rel, "vendored:path"
                          if any(p in VENDORED_DIRS for p in Path(rel).parts)
                          else "vendored:header-or-copyright")
                    continue
            result.files.append(Path(rel))
    result.files.sort(key=lambda p: p.as_posix())
    result.all_files.sort(key=lambda p: p.as_posix())
    result.manifests.sort(key=lambda p: p.as_posix())
    result.skipped_counts = dict(skipped_counts)
    if profiler is not None:
        profiler.add("filtering", 0.0,
                     excluded=skipped_counts.get("vendored:path", 0)
                     + skipped_counts.get("vendored:header-or-copyright", 0))
    return result


def discover_files(root: str | Path, include_vendored: bool = False,
                   profiler=None) -> list[Path]:
    """List the project's source files as paths relative to *root*.

    Walks the whole tree once (see :func:`discover_project`),
    skipping every directory in EXCLUDE_DIRS, and keeps source files
    (SOURCE_EXTENSIONS), dependency manifests (MANIFEST_FILES), plus
    ``*.sql`` and ``*.json`` files that the config-key (R7) and
    database-table (R8) rules need. Vendored / generated third-party
    files (``vendor/`` trees, a copied library like docopt.py, a
    generated file) are NOT the project's own code and are skipped —
    see codescope.vendored — unless *include_vendored* is True. The
    scanner passes the full list (vendored included) to the symbol
    table as ``all_files`` so B4's "does this module exist" check
    sees files that exist on disk even when no rule runs on them:
    excluding a vendored file from the rule run must not make an
    import of it read as missing. Returned paths are relative to
    *root*, in POSIX style, sorted for stable output.

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    accumulates a ``filtering`` bucket: the time spent in the
    vendored check per file, with an ``excluded`` count. Passing no
    profiler changes nothing about the listing.

    For the exclusion reasons and the file-guard classifications,
    use :func:`discover_project` directly.
    """
    result = discover_project(root, profiler=profiler)
    return result.all_files if include_vendored else result.files


__all__ = ["prepare_source", "discover_files", "discover_project",
           "DiscoveryResult", "SkippedFile"]
