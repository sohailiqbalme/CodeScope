/** Combines server snapshots and cursor-based event pages into the file and stage state consumed by LiveScanScreen. */
// useLiveScan — the shared live connection for the 3D view.
//
// Cursor-based polling against the backend event log (no SSE/WebSocket:
// the API is poll-based and a cursor replay gives refresh recovery for
// free). Two loops:
//   - events every 750 ms (after = last_event_id) — applied incrementally
//     to the local state, and appended to the activity feed;
//   - full state every 5 s — reconciles the local state with the SQLite
//     snapshot (the snapshot is the truth; the event reducer is only an
//     optimisation so the scene moves between reconciliations).
// On mount the snapshot loads first, then the event log replays from
// seq 0 (catch-up loop while has_more) — that is the refresh recovery:
// the whole scene rebuilds from persisted state, no duplicate worker.
// On terminal status (done/failed/cancelled) both loops stop after one
// final state fetch. When the server is unreachable `connected` goes
// false and the last known state keeps showing (never a frozen scene).

import { useCallback, useEffect, useReducer, useRef, useState } from 'react';
import { api } from './api';
import type {
  ApiErrorBody,
  CacheSummary,
  FixRecord,
  JobStatus,
  JobTool,
  LiveFile,
  ProgressSnapshot,
  ScanEvent,
  ScanMode,
  ScanState,
} from './api';

export interface LiveCounts {
  total_findings: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  files_with_findings: number;
  files_total: number;
  files_completed: number;
}

export interface LiveState {
  jobId: string;
  /** The scan currently running on this job (a verification rescan is
   *  a second scan_id on the same job — see the reset in the reducer). */
  scanId: number | null;
  status: JobStatus;
  source: string;
  sourceType: string;
  mode: ScanMode;
  stage: string | null;
  startedAt: string | null;
  elapsedSeconds: number | null;
  progress: ProgressSnapshot | null;
  files: LiveFile[];
  tools: JobTool[];
  counts: LiveCounts | null;
  cache: CacheSummary | null;
  warnings: string[];
  error: ApiErrorBody | null;
  fixes: FixRecord[];
  /** Newest first, capped at 100. */
  feed: ScanEvent[];
  lastEventId: number;
  /** False while the server cannot be reached (last known state kept). */
  connected: boolean;
  /** A verification rescan (second pass) is running on this job. */
  verificationPass: boolean;
  /** True when this state was rebuilt from persisted data after load. */
  recovered: boolean;
  /** True once the first snapshot + event replay have landed. */
  loaded: boolean;
  duplicatesRemoved: number;
}

const EMPTY_COUNTS: LiveCounts = {
  total_findings: 0,
  by_severity: {},
  by_category: {},
  files_with_findings: 0,
  files_total: 0,
  files_completed: 0,
};

const TERMINAL: JobStatus[] = ['done', 'failed', 'cancelled'];

/**
 * Create a fresh cursor, counters and selection state before the first server snapshot.
 */
function initialState(jobId: string): LiveState {
  return {
    jobId,
    scanId: null,
    status: 'queued',
    source: '',
    sourceType: '',
    mode: 'standard',
    stage: null,
    startedAt: null,
    elapsedSeconds: null,
    progress: null,
    files: [],
    tools: [],
    counts: null,
    cache: null,
    warnings: [],
    error: null,
    fixes: [],
    feed: [],
    lastEventId: 0,
    connected: true,
    verificationPass: false,
    recovered: false,
    loaded: false,
    duplicatesRemoved: 0,
  };
}

type Action =
  | { type: 'snapshot'; state: ScanState; recovered: boolean }
  | { type: 'events'; events: ScanEvent[]; lastEventId: number }
  | { type: 'connected'; connected: boolean }
  | { type: 'tick'; elapsedSeconds: number };

/**
 * Merge a partial event into its file record, preserving information from earlier stages.
 */
function upsertFile(files: LiveFile[], patch: Partial<LiveFile> & { file_path: string }): LiveFile[] {
  const idx = files.findIndex((f) => f.file_path === patch.file_path);
  if (idx === -1) {
    const fresh: LiveFile = {
      file_id: patch.file_path,
      file_path: patch.file_path,
      language: patch.language ?? null,
      size: patch.size ?? null,
      cache_state: patch.cache_state ?? null,
      status: patch.status ?? 'discovered',
      stage_status: patch.stage_status ?? {},
      findings_count: patch.findings_count ?? 0,
      duration_seconds: patch.duration_seconds ?? null,
      error: patch.error ?? null,
    };
    return [...files, fresh];
  }
  const next = [...files];
  const prev = next[idx];
  next[idx] = {
    ...prev,
    ...patch,
    stage_status: { ...prev.stage_status, ...(patch.stage_status ?? {}) },
  };
  return next;
}

/**
 * Project one server event onto the live view while leaving unrelated state intact.
 */
function applyEvent(state: LiveState, ev: ScanEvent): LiveState {
  const meta = (ev.metadata ?? {}) as Record<string, unknown>;
  const filePath = ev.file_path ?? ev.file_id ?? null;
  switch (ev.event_type) {
    case 'file_discovered':
    case 'file_queued': {
      if (!filePath) return state;
      return {
        ...state,
        files: upsertFile(state.files, {
          file_path: filePath,
          language: ev.language,
          size: typeof meta.size === 'number' ? meta.size : null,
          status: ev.event_type === 'file_discovered' ? 'discovered' : 'queued',
          stage_status: { discovery: 'completed' },
        }),
      };
    }
    case 'file_stage_started': {
      if (!filePath || !ev.stage) return state;
      return {
        ...state,
        files: upsertFile(state.files, {
          file_path: filePath,
          status: 'processing',
          stage_status: { [ev.stage]: 'running' },
        }),
      };
    }
    case 'file_stage_completed': {
      if (!filePath || !ev.stage) return state;
      return {
        ...state,
        files: upsertFile(state.files, {
          file_path: filePath,
          cache_state:
            typeof meta.cache_state === 'string'
              ? meta.cache_state
              : undefined,
          stage_status: { [ev.stage]: 'completed' },
        }),
      };
    }
    case 'file_stage_failed': {
      if (!filePath || !ev.stage) return state;
      return {
        ...state,
        files: upsertFile(state.files, {
          file_path: filePath,
          status: 'failed',
          stage_status: { [ev.stage]: 'failed' },
          error: typeof meta.error === 'string' ? meta.error : null,
        }),
      };
    }
    case 'stage_started':
    case 'stage_completed':
    case 'stage_failed': {
      if (!state.progress || !ev.stage) return state;
      const status =
        ev.event_type === 'stage_started'
          ? 'running'
          : ev.event_type === 'stage_completed'
            ? 'completed'
            : 'failed';
      return {
        ...state,
        progress: {
          ...state.progress,
          stages: state.progress.stages.map((s) =>
            s.key === ev.stage
              ? {
                  ...s,
                  status: status as 'waiting' | 'running' | 'completed' | 'failed',
                  fraction:
                    status === 'completed' ? 1 : status === 'failed' ? 0 : s.fraction,
                  duration_seconds:
                    typeof meta.duration_seconds === 'number'
                      ? meta.duration_seconds
                      : s.duration_seconds,
                }
              : s,
          ),
        },
      };
    }
    case 'tool_started':
    case 'tool_completed':
    case 'tool_failed':
    case 'tool_cached':
    case 'tool_skipped':
    case 'tool_timeout': {
      const tool = typeof meta.tool === 'string' ? meta.tool : null;
      if (!tool) return state;
      const status = (ev.status ?? 'running') as JobTool['status'];
      const idx = state.tools.findIndex((t) => t.tool === tool);
      const row: JobTool = {
        tool,
        status,
        elapsed_seconds:
          typeof meta.elapsed_seconds === 'number' ? meta.elapsed_seconds : undefined,
      };
      const tools =
        idx === -1 ? [...state.tools, row] : state.tools.map((t, i) => (i === idx ? { ...t, ...row } : t));
      return { ...state, tools };
    }
    case 'finding_detected': {
      const counts = state.counts ?? { ...EMPTY_COUNTS };
      const severity =
        typeof meta.severity === 'string' ? meta.severity : 'Low';
      const bySeverity = { ...counts.by_severity };
      bySeverity[severity] = (bySeverity[severity] ?? 0) + 1;
      const files = filePath
        ? state.files.map((f) =>
            f.file_path === filePath ? { ...f, findings_count: f.findings_count + 1 } : f,
          )
        : state.files;
      return {
        ...state,
        counts: { ...counts, total_findings: counts.total_findings + 1, by_severity: bySeverity },
        files,
      };
    }
    case 'duplicate_finding_removed':
      return { ...state, duplicatesRemoved: state.duplicatesRemoved + 1 };
    case 'verification_started':
      return { ...state, verificationPass: true };
    case 'verification_completed':
      return { ...state, verificationPass: false };
    case 'scan_completed':
    case 'scan_failed':
    case 'scan_cancelled':
      // Terminal status arrives via the reconciling state fetch; the
      // event only nudges the local status so the scene reacts at once.
      return {
        ...state,
        status:
          ev.event_type === 'scan_completed'
            ? 'done'
            : ev.event_type === 'scan_failed'
              ? 'failed'
              : 'cancelled',
      };
    default:
      return state;
  }
}

/**
 * Reconcile complete snapshots with incremental events and reset counts when a verification
 * pass begins.
 */
function reducer(state: LiveState, action: Action): LiveState {
  switch (action.type) {
    case 'snapshot': {
      const s = action.state;
      return {
        ...state,
        scanId: s.scan_id,
        status: s.status,
        source: s.source,
        sourceType: s.source_type,
        mode: s.mode,
        stage: s.stage,
        startedAt: s.started_at,
        elapsedSeconds: s.elapsed_seconds,
        progress: s.progress,
        files: s.files,
        tools: s.tools,
        counts: s.counts,
        cache: s.cache,
        warnings: s.warnings,
        error: s.error,
        fixes: s.fixes,
        recovered: state.recovered || action.recovered,
        loaded: true,
      };
    }
    case 'events': {
      let next = state;
      for (const ev of action.events) {
        // A new scan on this job (verification rescan = second pass)
        // starts a fresh count: without this, the second pass's
        // finding_detected events add to the first pass's totals and
        // the header briefly shows e.g. 24 findings for a 12-finding
        // scan. The 5 s snapshot reconcile would fix it, but the live
        // numbers must be right between reconciliations too.
        if (
          ev.scan_id !== null &&
          ev.scan_id !== undefined &&
          next.scanId !== null &&
          ev.scan_id !== next.scanId
        ) {
          // Only the finding-derived counters reset: files_total /
          // files_completed describe the project (same working copy
          // in both passes), and files_with_findings is recomputed
          // from the files below. Blanket-zeroing the whole counts
          // object made the header read "0 files" until the next
          // 5 s snapshot reconcile.
          next = {
            ...next,
            scanId: ev.scan_id,
            counts: next.counts
              ? { ...next.counts, total_findings: 0, by_severity: {}, by_category: {} }
              : { ...EMPTY_COUNTS },
            duplicatesRemoved: 0,
            files: next.files.map((f) => ({ ...f, findings_count: 0 })),
          };
        } else if (
          ev.scan_id !== null &&
          ev.scan_id !== undefined &&
          next.scanId === null
        ) {
          next = { ...next, scanId: ev.scan_id };
        }
        next = applyEvent(next, ev);
      }
      // files_with_findings follows the files' own counters, so it
      // stays right across a pass boundary (see the reset above).
      if (next.counts) {
        const withFindings = next.files.filter((f) => f.findings_count > 0).length;
        next = {
          ...next,
          counts: {
            ...next.counts,
            files_total: Math.max(next.counts.files_total, next.files.length),
            files_with_findings: withFindings,
          },
        };
      }
      // Feed: newest first, capped at 100. Only real events, in order.
      const feed = [...action.events].reverse().concat(next.feed).slice(0, 100);
      return { ...next, feed, lastEventId: Math.max(next.lastEventId, action.lastEventId) };
    }
    case 'connected':
      return state.connected === action.connected ? state : { ...state, connected: action.connected };
    case 'tick':
      return { ...state, elapsedSeconds: action.elapsedSeconds };
    default:
      return state;
  }
}

/** Poll interval for the event stream (ms). Tunable. */
export const EVENTS_POLL_MS = 750;
/** Poll interval for the reconciling state snapshot (ms). */
export const STATE_POLL_MS = 5000;

/**
 * Subscribe to one job by polling its snapshot and event cursor. Effect cleanup stops timers
 * for stale jobs.
 */
export function useLiveScan(jobId: string | null): LiveState & { refresh: () => void } {
  const [state, dispatch] = useReducer(reducer, jobId ?? '', initialState);
  const [refreshTick, setRefreshTick] = useState(0);
  const stateRef = useRef(state);
  stateRef.current = state;

  /**
   * Trigger a fresh snapshot without submitting another scan.
   */
  const refresh = useCallback(() => setRefreshTick((t) => t + 1), []);

  // Initial load: snapshot, then replay the event log from seq 0.
  useEffect(() => {
    if (!jobId) return;
    let alive = true;
    (async () => {
      try {
        const snap = await api.getState(jobId);
        if (!alive) return;
        dispatch({ type: 'snapshot', state: snap, recovered: true });
        dispatch({ type: 'connected', connected: true });
        // Catch-up replay: the feed + lastEventId from the stored log.
        let after = 0;
        for (let page = 0; page < 10; page++) {
          const res = await api.getEvents(jobId, after, 500);
          if (!alive) return;
          dispatch({ type: 'events', events: res.events, lastEventId: res.last_event_id });
          if (!res.has_more || res.events.length === 0) break;
          after = res.events[res.events.length - 1].seq;
          if (after >= res.last_event_id) break;
        }
        // Replay builds the feed first. Restore the authoritative counters last
        // so a refresh cannot count findings already included in the snapshot.
        const current = TERMINAL.includes(snap.status) ? snap : await api.getState(jobId);
        if (alive) dispatch({ type: 'snapshot', state: current, recovered: true });
      } catch {
        if (alive) dispatch({ type: 'connected', connected: false });
      }
    })();
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobId, refreshTick]);

  // Event stream polling.
  useEffect(() => {
    if (!jobId || !state.loaded) return;
    if (TERMINAL.includes(state.status)) return;
    const timer = setInterval(() => {
      const cur = stateRef.current;
      if (TERMINAL.includes(cur.status)) return;
      api
        .getEvents(jobId, cur.lastEventId, 200)
        .then((res) => {
          dispatch({ type: 'connected', connected: true });
          if (res.events.length > 0) {
            dispatch({ type: 'events', events: res.events, lastEventId: res.last_event_id });
          } else if (res.last_event_id > cur.lastEventId) {
            dispatch({ type: 'events', events: [], lastEventId: res.last_event_id });
          }
          if (res.status !== cur.status && TERMINAL.includes(res.status as JobStatus)) {
            api.getState(jobId).then((snap) => dispatch({ type: 'snapshot', state: snap, recovered: false })).catch(() => undefined);
          }
        })
        .catch(() => dispatch({ type: 'connected', connected: false }));
    }, EVENTS_POLL_MS);
    return () => clearInterval(timer);
  }, [jobId, state.loaded, state.status]);

  // Reconciling state snapshot.
  useEffect(() => {
    if (!jobId || !state.loaded) return;
    if (TERMINAL.includes(state.status)) return;
    const timer = setInterval(() => {
      const cur = stateRef.current;
      if (TERMINAL.includes(cur.status)) return;
      api
        .getState(jobId)
        .then((snap) => {
          dispatch({ type: 'connected', connected: true });
          dispatch({ type: 'snapshot', state: snap, recovered: false });
        })
        .catch(() => dispatch({ type: 'connected', connected: false }));
    }, STATE_POLL_MS);
    return () => clearInterval(timer);
  }, [jobId, state.loaded, state.status]);

  // Elapsed-time ticker while the scan runs.
  useEffect(() => {
    if (!jobId || !state.startedAt) return;
    if (TERMINAL.includes(state.status)) return;
    const started = new Date(state.startedAt).getTime();
    const timer = setInterval(() => {
      dispatch({ type: 'tick', elapsedSeconds: Math.max(0, (Date.now() - started) / 1000) });
    }, 1000);
    return () => clearInterval(timer);
  }, [jobId, state.startedAt, state.status]);

  return { ...state, refresh };
}
