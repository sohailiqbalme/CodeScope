# Converts stage durations, bytes, counters and process memory into the performance report returned
# and saved by scanner.
"""CodeScope — real-time scan profiler (speed programme, Phase 2).

A ``ScanProfiler`` records per-stage timings for one scan: wall time,
file/byte counts, findings counts and peak RSS per stage. It is
instrumentation only — it never changes what a scan finds.

Stages recorded (see DESIGN.md "Profiler"): source preparation
(clone / ZIP extraction), discovery, filtering, fingerprinting, file
reading, lexical analysis, Python parsing, Tree-sitter parsing, AST
processing, symbol table, semantic rules (one stage per rule:
SYNTAX, R1-R10, B1-B6, B4), dependency checks (manifest parsing,
usage scan, registry lookups per ecosystem, runtime EOL), external
tools (one stage per tool plus the parallel wall time),
normalisation (one stage per tool), dedup, SQLite persistence.

Overhead is two ``time.monotonic()`` calls per timed span plus one
``getrusage`` per stage — negligible next to the work being timed.
The profiler keeps no ASTs and no file contents, only the SHA-256
fingerprints (see :meth:`ScanProfiler.fingerprint`).

The report is a plain dict (JSON-serialisable). ``scanner.scan``
writes it next to the scan database as
``perf-scan-<scan_id>.json`` and also returns it in the scan result
under ``"performance"``.
"""
from __future__ import annotations

import hashlib
import json
import sys

if sys.platform == "win32":
    import psutil
else:
    import resource
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


# Stamp records in UTC for comparison across requests and saved reports.
# Called by report, __init__. Returns str.
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Called by add, stage. Returns int.
def _peak_rss_kib() -> int:
    """Peak resident set size of this process, in KiB.

    ``ru_maxrss`` is KiB on Linux and bytes on macOS; normalise to KiB.
    It is a process-wide high-water mark, so a stage's value is the
    peak reached *up to the end of that stage*, not the stage's own
    allocation — read it as "peak memory so far", which is what
    matters for OOM risk.
    """
    if sys.platform == "win32":
        # Windows exposes its peak working set in bytes. Reports use KiB on every platform.
        return psutil.Process().memory_info().peak_wset // 1024
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(value // 1024)
    return int(value)


# Used by stage.
class _StageHandle:
    """Mutable record for one stage while it runs.

    The caller may set ``files``, ``bytes`` (as ``n_bytes``), ``findings``
    and ``status`` inside the ``with`` block; they are merged into the
    finished record on exit.
    """

    # Inputs: name, started_offset_ms, meta. Returns None. Updates instance state.
    def __init__(self, name: str, started_offset_ms: float, **meta):
        self.name = name
        self.started_offset_ms = started_offset_ms
        self.files = 0
        self.n_bytes = 0
        self.findings = 0
        self.status = "ok"
        self.meta = dict(meta)

    # Freeze timing and counts in the report format before the mutable stage handle is released.
    # Called by stage. Inputs: duration_ms, peak_rss_kib. Returns dict.
    def to_record(self, duration_ms: float, peak_rss_kib: int) -> dict:
        record = {
            "name": self.name,
            "started_offset_ms": round(self.started_offset_ms, 1),
            "duration_ms": round(duration_ms, 1),
            "files": self.files,
            "bytes": self.n_bytes,
            "findings": self.findings,
            "status": self.status,
            "peak_rss_kib": peak_rss_kib,
        }
        record.update(self.meta)
        return record


class ScanProfiler:
    """Per-scan performance recorder.

    Usage::

        profiler = ScanProfiler(source=source)
        with profiler.stage("discovery") as st:
            files = discover_files(root)
            st.files = len(files)
        report = profiler.report()
    """

    # Inputs: scan_id, source. Returns None. Updates instance state.
    def __init__(self, scan_id: int | None = None, source: str = ""):
        self.scan_id = scan_id
        self.source = source
        self.started_at = _now_iso()
        self._started_mono = time.monotonic()
        self._stages: list[dict] = []
        # Accumulated sub-stage buckets (per-file loops inside one
        # stage, e.g. file reading inside the symbol-table build).
        # name -> record dict (durations summed; files/bytes/findings
        # summed; other meta keys summed if numeric, else last wins).
        self._buckets: dict[str, dict] = {}
        self._bucket_order: list[str] = []
        # SHA-256 fingerprints from fingerprint(): {rel_posix: hex}.
        # Kept in memory for the later cache phase; the report carries
        # only the count + total bytes, not the 10k-entry map.
        self.fingerprints: dict[str, str] = {}
        self.fingerprinted_bytes = 0
        self.cache_hits = 0
        self.cache_misses = 0
        # Set by the cache phase (scanner) when a scan actually used
        # the cache; the report schema is unchanged — the same
        # {hits, misses, note} keys, with real counts and a note that
        # says what the counts cover.
        self.cache_note = (
            "no cache exists yet — every file is read and "
            "parsed on every scan")
        self._total_files = 0
        self._total_bytes = 0
        self._total_findings = 0

    # ------------------------------------------------------------ timing
    # Measure the stage start relative to the scan clock so independent spans can be ordered.
    # Called by add, stage. Returns float.
    def _offset_ms(self) -> float:
        return (time.monotonic() - self._started_mono) * 1000.0

    # Called by fingerprint. Inputs: name, meta. Yields records or a context handle.
    @contextmanager
    def stage(self, name: str, **meta):
        """Time one stage; yields a handle to record counts on."""
        handle = _StageHandle(name, self._offset_ms(), **meta)
        started = time.monotonic()
        try:
            yield handle
        except Exception:
            handle.status = "error"
            raise
        finally:
            duration_ms = (time.monotonic() - started) * 1000.0
            self._stages.append(
                handle.to_record(duration_ms, _peak_rss_kib()))

    def record(self, name: str, duration_ms: float, files: int = 0,
               n_bytes: int = 0, findings: int = 0, status: str = "ok",
               started_offset_ms: float | None = None, **meta) -> dict:
        """Record one already-measured stage (e.g. a tool's own elapsed)."""
        record = {
            "name": name,
            "started_offset_ms": round(
                self._offset_ms() if started_offset_ms is None
                else started_offset_ms, 1),
            "duration_ms": round(duration_ms, 1),
            "files": files,
            "bytes": n_bytes,
            "findings": findings,
            "status": status,
            "peak_rss_kib": _peak_rss_kib(),
        }
        record.update(meta)
        self._stages.append(record)
        return record

    # Inputs: name, duration_ms, files, n_bytes, findings, meta. Returns None. Updates instance
    # state.
    def add(self, name: str, duration_ms: float, files: int = 0,
            n_bytes: int = 0, findings: int = 0, **meta) -> None:
        """Accumulate time/counts into a named sub-stage bucket.

        For per-file loops: call once per file with that file's time.
        Buckets are emitted as stages in the final report, ordered by
        the offset of their first contribution.
        """
        bucket = self._buckets.get(name)
        if bucket is None:
            bucket = {
                "name": name,
                "started_offset_ms": round(self._offset_ms(), 1),
                "duration_ms": 0.0,
                "files": 0,
                "bytes": 0,
                "findings": 0,
                "status": "ok",
                "peak_rss_kib": _peak_rss_kib(),
            }
            self._buckets[name] = bucket
            self._bucket_order.append(name)
        bucket["duration_ms"] += duration_ms
        bucket["files"] += files
        bucket["bytes"] += n_bytes
        bucket["findings"] += findings
        bucket["peak_rss_kib"] = max(
            bucket["peak_rss_kib"], _peak_rss_kib())
        for key, value in meta.items():
            if isinstance(value, (int, float)) and isinstance(
                    bucket.get(key), (int, float)):
                bucket[key] += value
            else:
                bucket[key] = value

    # ------------------------------------------------------- fingerprinting
    # Inputs: root, files. Returns dict[str, str]. Updates instance state.
    def fingerprint(self, root, files) -> dict[str, str]:
        """SHA-256 every file; record a ``fingerprinting`` stage.

        Reads each file once in 1 MiB chunks (hashing is ~GB/s, so
        this stage is dominated by disk reads). The map is kept on
        ``self.fingerprints`` for the later cache phase; the report
        records only the file count and total bytes. Returns the map.
        """
        root = Path(root)
        result: dict[str, str] = {}
        total_bytes = 0
        with self.stage("fingerprinting") as st:
            for rel in files:
                rel_posix = Path(rel).as_posix()
                digest = hashlib.sha256()
                try:
                    with open(root / rel_posix, "rb") as fh:
                        while True:
                            chunk = fh.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                            total_bytes += len(chunk)
                except OSError:
                    continue
                result[rel_posix] = digest.hexdigest()
            st.files = len(result)
            st.n_bytes = total_bytes
        self.fingerprints = result
        self.fingerprinted_bytes = total_bytes
        return result

    # ------------------------------------------------------------ totals
    # Update only supplied aggregate counts so independent stages can contribute separately.
    # Inputs: files, n_bytes, findings. Returns None. Updates instance state.
    def set_totals(self, files: int | None = None,
                   n_bytes: int | None = None,
                   findings: int | None = None) -> None:
        if files is not None:
            self._total_files = files
        if n_bytes is not None:
            self._total_bytes = n_bytes
        if findings is not None:
            self._total_findings = findings

    # ------------------------------------------------------------ report
    # Called by write_json. Returns dict.
    def report(self) -> dict:
        """The structured performance report (JSON-serialisable)."""
        stages = [dict(s) for s in self._stages]
        for name in self._bucket_order:
            bucket = dict(self._buckets[name])
            bucket["duration_ms"] = round(bucket["duration_ms"], 1)
            stages.append(bucket)
        stages.sort(key=lambda s: s["started_offset_ms"])
        total_ms = (time.monotonic() - self._started_mono) * 1000.0
        return {
            "scan_id": self.scan_id,
            "source": self.source,
            "started_at": self.started_at,
            "finished_at": _now_iso(),
            "total_duration_ms": round(total_ms, 1),
            "peak_rss_kib": _peak_rss_kib(),
            "totals": {
                "files": self._total_files,
                "bytes": self._total_bytes,
                "findings": self._total_findings,
            },
            "cache": {
                "hits": self.cache_hits,
                "misses": self.cache_misses,
                "note": self.cache_note,
            },
            "fingerprints": {
                "files": len(self.fingerprints),
                "bytes": self.fingerprinted_bytes,
            },
            "stages": stages,
        }

    def write_json(self, path) -> Path:
        """Write the report to *path* (creating parents) and return it."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.report(), fh, indent=2)
        return path


__all__ = ["ScanProfiler", "_peak_rss_kib"]
