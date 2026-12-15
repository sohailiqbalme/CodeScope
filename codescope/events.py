# Converts worker notifications into ordered events and per-file state in store. Server clients can
# replay them by sequence number.
"""CodeScope — backend event system (3D backend, 2026-12-02).

A decoupled, persistent event log every analysis module publishes to
and the 3D view replays from. The log is the source of truth for UI
state recovery: after a browser refresh (or a server restart) the
frontend replays ``GET /api/scans/{job_id}/events?after=0`` and
rebuilds the scene — no duplicate worker is ever spawned.

Event schema (the contract Worker B builds against)::

    {scan_id, event_id, event_type, file_id, file_path, language,
     stage, status, timestamp (ISO-8601 UTC), metadata}

plus ``seq`` — the per-job monotonic cursor the polling endpoint
uses (``after=<seq>``) — and ``job_id`` (which job the event belongs
to; one job can run two scans over its life: the first scan and a
verification rescan, distinguished by ``scan_id``).

Idempotency: every event has a deterministic ``event_id``
(``{job_id}:{scan_id}:{event_type}:{sha16 of type/file/stage/status/
metadata}``) and ``scan_events.event_id`` is the PRIMARY KEY, written
with ``INSERT OR IGNORE`` — re-publishing the same event (a retried
callback, a replayed stage report) is a no-op, never a duplicate.
Callers that need an exact id (tests, one-shot lifecycle events) may
pass ``event_id`` explicitly.

Durability / performance: :class:`EventManager` buffers publishes
under a lock and flushes in batches (≥100 events, ≥1 s old, or an
explicit ``flush()``). Read paths (the events endpoint, the state
snapshot) flush first, so polling never misses buffered events. A
crash loses at most one unflushed buffer of non-critical progress
events; the scan row / job row / findings are the durability boundary
for the scan itself (see ``store.FindingWriter``).

Side effects: flushing an event also upserts the materialised state
it describes (``scan_stages`` / ``scan_files`` / ``scan_tools``), so
the state snapshot is a plain SQLite read instead of an event replay.
No AST blobs and no source text are ever stored in events — ASTs are
re-parsed on demand from the working copy (see the AST endpoint).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone

from . import store

logger = logging.getLogger(__name__)

# The event types the system publishes. Anything outside this set is
# a caller bug (ValueError) — a typo'd type must never silently enter
# the log, or the 3D view would never see it.
EVENT_TYPES = frozenset(
    {
        # Scan lifecycle
        "scan_started",
        "scan_completed",
        "scan_failed",
        "scan_cancelled",
        # Stages (stage = one of the seven 3D stage keys in progress.py)
        "stage_started",
        "stage_completed",
        "stage_failed",
        # Files
        "file_discovered",
        "file_queued",
        "file_stage_started",
        "file_stage_completed",
        "file_stage_failed",
        # Tools (metadata carries the tool name)
        "tool_started",
        "tool_completed",
        "tool_failed",
        "tool_cached",
        "tool_skipped",
        "tool_timeout",
        # Findings (metadata carries tool/rule/severity/category/line;
        # NEVER a secret value — see the redaction note in server.py)
        "finding_detected",
        "finding_normalized",
        "duplicate_finding_removed",
        # Fixes & verification
        "fix_approved",
        "fix_applied",
        "fix_failed",
        "verification_started",
        "verification_completed",
    }
)

# Tool-event names from tools.run_all -> event types.
TOOL_EVENT_TYPES = {
    "started": "tool_started",
    "finished": "tool_completed",
    "cached": "tool_cached",
    "timeout": "tool_timeout",
    "skipped": "tool_skipped",
    "error": "tool_failed",
    "cancelled": "tool_failed",
}

# Tool-event names -> the stored tool status (mirrors server.py).
TOOL_EVENT_STATUS = {
    "started": "running",
    "finished": "done",
    "cached": "cached",
    "timeout": "timeout",
    "skipped": "skipped",
    "error": "error",
    "cancelled": "cancelled",
}


# Stamp records in UTC for comparison across requests and saved reports.
# Called by publish. Returns str.
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Hard cap on buffered (unpersisted) events per manager: a flush that
# keeps failing re-queues its batch (see _flush_locked), and without
# a cap a permanently broken database would grow the buffer without
# bound. 5,000 events is far above any real scan's in-flight batch.
_MAX_BUFFERED_EVENTS = 5000


# Called by publish. Inputs: job_id, scan_id, event_type, file_id, stage, status, metadata. Returns
# str.
def _stable_event_id(
    job_id: str, scan_id, event_type: str, file_id, stage, status, metadata: dict
) -> str:
    """Deterministic idempotency key for an event.

    Two publishes with the same (job, scan, type, file, stage, status,
    metadata) produce the same id — and therefore the same stored row.
    Different metadata (a different finding, a different error) gives
    a different id, so genuinely distinct events are never merged.
    """
    key = json.dumps(
        {"t": event_type, "f": file_id, "s": stage, "st": status, "m": metadata or {}},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return f"{job_id}:{scan_id}:{event_type}:{digest}"


class EventManager:
    """Thread-safe buffered publisher of scan events for one job.

    One manager per job (the server keeps it on the job dict, next to
    the ToolRunHandle — runtime-only, never persisted). All publishes
    from any thread (scan thread, tools track) serialise on one lock;
    ``seq`` values are assigned under that lock, seeded from the
    stored MAX(seq) so a restarted process continues the sequence
    instead of reusing cursors.
    """

    # Inputs: db_path, job_id, scan_id, flush_batch, flush_interval_s. Returns None. Updates
    # instance state.
    def __init__(
        self,
        db_path,
        job_id: str,
        scan_id=None,
        flush_batch: int = 100,
        flush_interval_s: float = 1.0,
    ):
        self.db_path = str(db_path)
        self.job_id = job_id
        self.scan_id = scan_id
        self.flush_batch = flush_batch
        self.flush_interval_s = flush_interval_s
        self._lock = threading.RLock()
        self._buffer: list[dict] = []
        self._seq: int | None = None
        self._last_flush = time.monotonic()

    # Inputs: scan_id. Returns None. Updates instance state.
    def set_scan_id(self, scan_id) -> None:
        """The scan this job is currently running (first scan / rescan)."""
        with self._lock:
            self.scan_id = scan_id

    # Open the configured server database with the same migration and concurrency settings as the
    # worker.
    # Called by replay, last_seq. Returns sqlite3.Connection.
    def _open_conn(self) -> sqlite3.Connection:
        """A connection with pragmas + the v4 tables (creates a fresh
        database on first use, migrates an old one in place).

        The busy timeout is short (5 s, not the store-wide 30 s):
        an event flush that cannot get the write lock fails fast and
        re-queues for the next flush instead of stalling the scan
        thread behind a long writer transaction.
        """
        conn = sqlite3.connect(self.db_path)
        store.apply_pragmas(conn)
        conn.execute("PRAGMA busy_timeout = 5000")
        store.ensure_jobs_table(conn)
        return conn

    # Reserve a monotonic cursor while the event lock prevents duplicate sequence numbers.
    # Called by publish. Returns int. Updates instance state.
    def _next_seq_locked(self) -> int:
        if self._seq is None:
            conn = self._open_conn()
            try:
                self._seq = store.max_event_seq(conn, self.job_id)
            finally:
                conn.close()
        self._seq += 1
        return self._seq

    # Inputs: event_type, file_id, file_path, language, stage, status, metadata, event_id, scan_id,
    # auto_flush. Returns dict | None. Raises ValueError.
    def publish(
        self,
        event_type: str,
        *,
        file_id=None,
        file_path=None,
        language=None,
        stage=None,
        status=None,
        metadata=None,
        event_id: str | None = None,
        scan_id=None,
        auto_flush: bool = True,
    ) -> dict | None:
        """Publish one event. Returns the event dict (with its seq).

        Unknown event types raise ValueError. The event is buffered
        and flushed in batches (see the module docstring); call
        :meth:`flush` before any read that must see it.

        ``auto_flush=False`` buffers only, never touching the
        database: the scanner's finding hook fires INSIDE the
        FindingWriter's flush transaction (before its commit, while
        it holds the database write lock), so a finding event that
        flushed here would block on that same lock until the busy
        timeout — and the writer could never commit. Buffered
        finding events are flushed by the next publish from a safe
        context (a stage/tool event) or by an explicit :meth:`flush`
        (scan end, read paths).
        """
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unknown event type: {event_type!r}")
        metadata = dict(metadata or {})
        with self._lock:
            seq = self._next_seq_locked()
            event = {
                "event_id": event_id
                or _stable_event_id(
                    self.job_id,
                    scan_id if scan_id is not None else self.scan_id,
                    event_type,
                    file_id,
                    stage,
                    status,
                    metadata,
                ),
                "job_id": self.job_id,
                "scan_id": scan_id if scan_id is not None else self.scan_id,
                "seq": seq,
                "event_type": event_type,
                "file_id": file_id,
                "file_path": file_path,
                "language": language,
                "stage": stage,
                "status": status,
                "timestamp": _now_iso(),
                "metadata": metadata,
            }
            self._buffer.append(event)
            if auto_flush and (
                len(self._buffer) >= self.flush_batch
                or time.monotonic() - self._last_flush >= self.flush_interval_s
            ):
                self._flush_locked()
            return dict(event)

    # Called by replay, last_seq. Returns int.
    def flush(self) -> int:
        """Write every buffered event now. Returns events inserted."""
        with self._lock:
            return self._flush_locked()

    # Drain pending writes while the caller holds the lock, preserving publication order.
    # Called by flush, publish. Returns int. Writes sqlite state and updates instance state.
    def _flush_locked(self) -> int:
        if not self._buffer:
            return 0
        events = self._buffer
        self._buffer = []
        self._last_flush = time.monotonic()
        inserted = 0
        conn = self._open_conn()
        try:
            for event in events:
                if store.insert_event(conn, event):
                    inserted += 1
                    self._apply_side_effects(conn, event)
            conn.commit()
        except Exception as exc:  # noqa: BLE001 - events never break a scan
            logger.warning(
                "could not persist %d events for job %s: %s",
                len(events),
                self.job_id,
                exc,
            )
            try:
                conn.rollback()
            except Exception as rollback_exc:  # noqa: BLE001 - best-effort
                logger.debug("event rollback failed: %s", rollback_exc)
            # The rollback undid the whole batch, so nothing in it
            # persisted: re-queue it for the next flush instead of
            # dropping the events (a transient "database is locked"
            # must not punch a hole in the refresh-recovery log).
            # Capped, so a permanently broken database cannot grow
            # the buffer without bound; oldest events drop first.
            self._buffer = (events + self._buffer)[:_MAX_BUFFERED_EVENTS]
        finally:
            conn.close()
        return inserted

    # Called by _flush_locked. Inputs: conn, event. Returns None.
    def _apply_side_effects(self, conn, event: dict) -> None:
        """Materialise the state an event describes (same transaction)."""
        etype = event["event_type"]
        job_id = event["job_id"]
        stage = event.get("stage")
        meta = event.get("metadata") or {}
        if etype in ("stage_started", "stage_completed", "stage_failed"):
            status = {
                "stage_started": "running",
                "stage_completed": "completed",
                "stage_failed": "failed",
            }[etype]
            started = event["timestamp"] if etype == "stage_started" else None
            finished = event["timestamp"] if etype != "stage_started" else None
            store.upsert_stage(
                conn,
                job_id,
                stage,
                status=status,
                started_at=started,
                finished_at=finished,
                duration_seconds=meta.get("duration_seconds"),
                files_done=meta.get("files_done"),
                files_total=meta.get("files_total"),
                detail=meta.get("detail") or meta,
            )
        elif etype in ("file_discovered", "file_queued"):
            store.upsert_file(
                conn,
                job_id,
                event["file_id"],
                language=event.get("language"),
                size=meta.get("size"),
                status="discovered" if etype == "file_discovered" else "queued",
                stage_status={"discovery": "completed"},
            )
        elif etype == "file_stage_started":
            store.upsert_file(
                conn,
                job_id,
                event["file_id"],
                language=event.get("language"),
                status="processing",
                stage_status={stage: "running"},
            )
        elif etype == "file_stage_completed":
            # A file is only "completed" when the whole scan finishes
            # (tools run project-wide after the per-file stages, so a
            # file that finished the semantic stage may still gain
            # findings). The server calls mark_all_files_completed()
            # on scan_completed; until then the file is processing.
            store.upsert_file(
                conn,
                job_id,
                event["file_id"],
                language=event.get("language"),
                cache_state=meta.get("cache_state"),
                status="processing",
                stage_status={stage: "completed"},
            )
        elif etype == "file_stage_failed":
            store.upsert_file(
                conn,
                job_id,
                event["file_id"],
                language=event.get("language"),
                status="failed",
                stage_status={stage: "failed"},
                error=meta.get("error"),
            )
        elif etype.startswith("tool_"):
            tool = meta.get("tool")
            if tool:
                # The event's status is the job's tool status
                # (running / done / cached / timeout / skipped /
                # error / cancelled) — use it directly so a cancelled
                # tool reads "cancelled" here too, not "error".
                status = event.get("status") or TOOL_EVENT_STATUS.get(
                    {
                        "tool_started": "started",
                        "tool_completed": "finished",
                        "tool_cached": "cached",
                        "tool_timeout": "timeout",
                        "tool_skipped": "skipped",
                        "tool_failed": "error",
                    }.get(etype, "")
                )
                store.upsert_tool(
                    conn,
                    job_id,
                    tool,
                    status=status,
                    elapsed_seconds=meta.get("elapsed_seconds"),
                    detail=meta,
                )
        elif etype == "finding_detected" and event.get("file_id"):
            conn.execute(
                "UPDATE scan_files SET findings_count ="
                " findings_count + 1 WHERE job_id = ? AND file_id = ?",
                (job_id, event["file_id"]),
            )

    # Returns None. Writes sqlite state.
    def mark_all_files_completed(self) -> None:
        """Mark every non-failed file completed (scan finished).

        Called by the server when the scan reaches its terminal state:
        per-file stages finish before the tools do, so only the scan
        itself can say a file is fully done.
        """
        self.flush()
        conn = self._open_conn()
        try:
            conn.execute(
                "UPDATE scan_files SET status = 'completed'"
                " WHERE job_id = ? AND status != 'failed'",
                (self.job_id,),
            )
            conn.commit()
        finally:
            conn.close()

    def replay(self, after_seq: int = 0, limit: int = 200) -> list[dict]:
        """All stored events for this job after a cursor (flushes first)."""
        self.flush()
        conn = self._open_conn()
        try:
            return store.list_events(conn, self.job_id, after_seq, limit)
        finally:
            conn.close()

    def last_seq(self) -> int:
        """The highest seq for this job (flushes first)."""
        self.flush()
        conn = self._open_conn()
        try:
            return store.max_event_seq(conn, self.job_id)
        finally:
            conn.close()

    def file_history(self, file_id: str, limit: int = 50) -> list[dict]:
        """One file's events, newest first (flushes first)."""
        self.flush()
        conn = self._open_conn()
        try:
            return store.list_file_events(conn, self.job_id, file_id, limit)
        finally:
            conn.close()


__all__ = [
    "EVENT_TYPES",
    "TOOL_EVENT_STATUS",
    "TOOL_EVENT_TYPES",
    "EventManager",
]
