# Reads, hashes and parses each requested file once. Shares text, trees and errors with
# symbol_table and rules until clear releases them.
"""CodeScope — single-pass parse context (speed programme, Phase 5).

One read per file, one parse per file, reused by every later stage.

``build_scan_context(root, files)`` walks the file list once and, for
each file, reads its bytes a single time, SHA-256s them (the
fingerprint the later cache phase needs), decodes the text once and
parses it once (Python ``ast`` or Tree-sitter for JS/TS). The result
is a :class:`ScanContext` holding one :class:`ParsedFile` per file:
its text, its parse tree (or the parse error, in the same wording
:mod:`codescope.parser` returns) and its fingerprint.

Downstream stages consume the context instead of re-reading and
re-parsing:

- :func:`codescope.symbol_table.build` collects symbols from the
  stored trees (no second read, no second parse);
- :func:`codescope.rules.rule_syntax` and
  :func:`codescope.rules.rule_b1_b2_b3_b5_b6` run on the stored trees
  (no third parse);
- config / SQL files are read through the context too, so
  ``_collect_config_and_tables`` stops re-reading them.

Memory bounds: the context holds file texts + parse trees for the
active scan only. Texts are ~the project's source size and trees
roughly 3-5x that for Python; on the 10,101-file synth-huge fixture
(11 MB of source) that is well inside the 6 GB VM. Nothing is ever
serialised into SQLite — the context is in-memory only, and
:meth:`ScanContext.clear` drops the trees and texts once the rules
have run (the scanner calls it before the external-tools stage, so
a long tool run does not carry the parse trees). The symbol table —
compact dataclass records, not trees — is what survives the scan.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import parser as parser_mod

__all__ = ["ParsedFile", "ScanContext", "build_scan_context"]

# Extensions with a real parser (see parser.parse_file). Anything else
# (config.json, *.sql, manifests) is kept as text only.
_PARSEABLE = {".py", ".js", ".jsx", ".ts", ".tsx"}


# Fields: rel, language, text, tree, error, sha256.
# Used by build_scan_context.
@dataclass
class ParsedFile:
    """One file's single-pass parse result."""

    rel: str  # path relative to the project root, POSIX style
    language: str | None  # 'python' / 'javascript' / 'typescript' / None
    text: str | None  # decoded file text (None when unreadable)
    tree: object | None  # ast.Module, or a Tree-sitter Tree, or None
    error: str | None  # parse error, same wording as parser.parse_*
    sha256: str | None  # hex digest of the raw bytes (None if unreadable)


# Fields: files, parsed, fingerprints, total_bytes.
# Used by build_scan_context.
@dataclass
class ScanContext:
    """The shared parse context for one scan.

    ``files`` is the rule-run file list (relative POSIX paths, in
    discovery order). ``parsed`` maps each of them to its
    :class:`ParsedFile`. ``fingerprints`` is the ``{rel: sha256}``
    map the later cache phase persists; ``total_bytes`` is the sum
    of the raw file sizes.
    """

    files: list[str] = field(default_factory=list)
    parsed: dict[str, ParsedFile] = field(default_factory=dict)
    fingerprints: dict[str, str] = field(default_factory=dict)
    total_bytes: int = 0

    # Called by tree, text. Inputs: rel. Returns ParsedFile | None.
    def get(self, rel: str) -> ParsedFile | None:
        """The parse result for *rel*, or None if it was never parsed."""
        return self.parsed.get(rel)

    def tree(self, rel: str):
        """The stored parse tree for *rel* (None if unparsed / failed)."""
        entry = self.parsed.get(rel)
        return entry.tree if entry is not None else None

    def text(self, rel: str) -> str | None:
        """The stored text for *rel* (None if unreadable)."""
        entry = self.parsed.get(rel)
        return entry.text if entry is not None else None

    def error(self, rel: str) -> str | None:
        """The stored parse error for *rel* (None when it parsed)."""
        entry = self.parsed.get(rel)
        return entry.error if entry is not None else None

    # Returns None. Updates instance state.
    def clear(self) -> None:
        """Drop every tree and text, keeping only fingerprints.

        Call once the rules have run: the symbol table (compact
        records) is what later stages need, and a long external-tool
        run must not carry 10k parse trees in memory. Fingerprints
        stay — the cache phase reads them off the profiler, which
        holds its own copy.
        """
        for entry in self.parsed.values():
            entry.tree = None
            entry.text = None
        self.parsed = {}


# Classify a relative path for parser dispatch or leave non-source inputs unclassified.
# Called by build_scan_context. Inputs: rel. Returns str | None.
def _language_for(rel: str) -> str | None:
    suffix = Path(rel).suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in {".js", ".jsx"}:
        return "javascript"
    if suffix in {".ts", ".tsx"}:
        return "typescript"
    return None


# Called by scanner.scan. Inputs: root, files, profiler. Returns ScanContext.
def build_scan_context(root, files, profiler=None) -> ScanContext:
    """Read + fingerprint + parse every file in *files* exactly once.

    *root* is the project root, *files* are paths relative to it (as
    returned by :func:`codescope.input.discover_files`). *profiler*
    (optional :class:`codescope.profiler.ScanProfiler`) records the
    same buckets the symbol-table build used to emit on its own:
    ``file_reading`` (read + decode), ``fingerprinting`` (a stage,
    with file count + total bytes — the profiler's
    ``fingerprints`` map is filled in too), ``python_parsing``
    (``ast.parse`` only) and ``tree_sitter_parsing``. Passing no
    profiler changes nothing about the context.

    A file that cannot be read gets ``text=None`` / ``tree=None`` /
    ``error=None`` (the symbol table treats it as an empty file, as
    before); a file that fails to parse gets ``tree=None`` plus the
    error string, and the Tree-sitter JS path still returns its
    partial tree when one was built (same as ``parser.parse_js``).
    Never raises for bad code.
    """
    root = Path(root)
    rel_files = [Path(f).as_posix() for f in files]
    context = ScanContext(files=rel_files)
    fp_t0 = time.monotonic()
    hash_ms = 0.0
    for rel in rel_files:
        t0 = time.monotonic()
        try:
            raw = (root / rel).read_bytes()
        except OSError:
            raw = None
        if profiler is not None:
            profiler.add("file_reading", (time.monotonic() - t0) * 1000.0,
                         files=1, n_bytes=len(raw) if raw is not None else 0)
        if raw is None:
            context.parsed[rel] = ParsedFile(
                rel=rel, language=_language_for(rel), text=None,
                tree=None, error=None, sha256=None)
            continue
        t0 = time.monotonic()
        digest = hashlib.sha256(raw).hexdigest()
        hash_ms += (time.monotonic() - t0) * 1000.0
        context.fingerprints[rel] = digest
        context.total_bytes += len(raw)
        # Hash raw bytes first. Replacement characters let malformed input remain inspectable
        # without changing the cache identity.
        text = raw.decode("utf-8", errors="replace")
        language = _language_for(rel)
        tree: object | None = None
        error: str | None = None
        if language == "python":
            t0 = time.monotonic()
            parsed, error = parser_mod.parse_python(rel, text)
            tree = parsed
            if profiler is not None:
                profiler.add("python_parsing",
                             (time.monotonic() - t0) * 1000.0, files=1,
                             n_bytes=len(raw))
        elif language in ("javascript", "typescript"):
            t0 = time.monotonic()
            # Keep the Tree object on ParsedFile while symbol visitors borrow its nodes and byte
            # ranges.
            parsed, error = parser_mod.parse_js(rel, text)
            tree = parsed
            if profiler is not None:
                profiler.add("tree_sitter_parsing",
                             (time.monotonic() - t0) * 1000.0, files=1,
                             n_bytes=len(raw))
        context.parsed[rel] = ParsedFile(
            rel=rel, language=language, text=text, tree=tree,
            error=error, sha256=digest)
    if profiler is not None:
        # The fingerprinting stage is the hashing only — the reads
        # and parses are in their own buckets (file_reading,
        # python_parsing, tree_sitter_parsing) and in the
        # parse_context stage, so this number stays comparable with
        # the old standalone fingerprinting stage.
        profiler.record("fingerprinting",
                        hash_ms,
                        files=len(context.fingerprints),
                        n_bytes=context.total_bytes,
                        started_offset_ms=(
                            fp_t0 - profiler._started_mono) * 1000.0)
        profiler.fingerprints = dict(context.fingerprints)
        profiler.fingerprinted_bytes = context.total_bytes
    return context
