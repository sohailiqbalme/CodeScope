/** Maps browser requests, ZIP uploads and server JSON to typed job, finding and error objects used by App and the inspection views. */
// CodeScope API client — talks to the FastAPI server on the same origin
// under /api. Every call either returns parsed data or throws an ApiError
// carrying the server's {error, detail, what_to_do} body (or a plain-words
// network error when the server cannot be reached at all).

export interface ApiErrorBody {
  error: string;
  detail?: string;
  what_to_do?: string;
}

/**
 * Represents a failed request with status, explanation and recovery advice for ErrorPanel.
 */
export class ApiError extends Error {
  readonly status: number | null;
  readonly detail: string;
  readonly whatToDo: string;
  readonly raw: string;

  /**
   * Initialize the API error with status, user-facing recovery advice and raw diagnostic
   * detail.
   */
  constructor(
    message: string,
    opts: { status?: number | null; detail?: string; whatToDo?: string; raw?: string } = {},
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = opts.status ?? null;
    this.detail = opts.detail ?? '';
    this.whatToDo = opts.whatToDo ?? '';
    this.raw = opts.raw ?? '';
  }
}

export type JobStatus = 'queued' | 'running' | 'done' | 'failed' | 'cancelled' | 'cancelling';

/** One external tool's progress inside a running scan (Phase 13). */
export interface JobTool {
  tool: string;
  status: 'pending' | 'running' | 'done' | 'cached' | 'timeout' | 'skipped' | 'error' | 'cancelled';
  elapsed_seconds?: number | null;
  cached_findings?: number | null;
  reason?: string;
  started_at?: string;
}

/** Scan modes (Phase 12): quick / standard / deep. */
export type ScanMode = 'quick' | 'standard' | 'deep';

/** The four result-export formats (codescope/exporter.py). */
export type ExportFormat = 'json' | 'csv' | 'markdown' | 'pdf';

/** The Results screen's current filters, passed to the export
 *  endpoint so the file holds exactly the findings on screen. */
export interface ExportFilters {
  severity?: string[];
  tool?: string;
  rule?: string;
  search?: string;
}

export const SCAN_MODES: ScanMode[] = ['quick', 'standard', 'deep'];

/** Plain-words description of each mode for the selector (mirrors
 *  codescope/modes.py MODE_DESCRIPTIONS — the server is authoritative
 *  for what a mode actually runs; this is only the label copy). */
export const MODE_INFO: Record<ScanMode, { label: string; summary: string; detail: string }> = {
  quick: {
    label: 'Quick',
    summary: 'Fast check — own rules, Ruff and Biome only.',
    detail:
      'Runs the own rules, Ruff and Biome. Skips Semgrep, Gitleaks, Trivy, OSV, Lizard, jscpd and the dependency checks. Not a complete security audit.',
  },
  standard: {
    label: 'Standard',
    summary: 'The full check — all rules and all tools.',
    detail:
      'Runs every check: the own rules, all eight external tools and the dependency checks, reusing valid cached results where safe and fresh. This is the default.',
  },
  deep: {
    label: 'Deep',
    summary: 'Full check with every tool re-validated from scratch.',
    detail:
      'Runs every check like Standard, but bypasses the tool-level result caches, so every configured tool re-validates from scratch. Slower; use it when you need a fresh, uncached answer.',
  },
};

/** One check a scan mode did not run (Phase 12). */
export interface SkippedCheck {
  check: string;
  label: string;
  reason: string;
}

/** The cache summary of a finished scan (Phase 4 / 11). */
export interface CacheSummary {
  hits: number;
  misses: number;
  registry_hits: number;
  registry_misses: number;
  hit_rate: number | null;
  analyzed: number;
  reused: number;
  deleted: number;
  affected_files: string[];
  project_id: string | null;
  warm_reuse: boolean;
  warm_reuse_scan_id: number | null;
  tool_cached?: number;
}

/** One profiler stage (Phase 2 / 14): per-stage timings carried on
 *  the scan result. The schema is the profiler's own — this type
 *  only reads it. */
export interface PerformanceStage {
  name: string;
  started_offset_ms: number;
  duration_ms: number;
  files: number;
  bytes: number;
  findings: number;
  status: string;
  peak_rss_kib: number;
  skipped_reason?: string | null;
  note?: string;
}

export interface PerformanceReport {
  scan_id: number | null;
  source: string;
  started_at: string;
  finished_at: string;
  total_duration_ms: number;
  peak_rss_kib: number;
  totals: { files: number; bytes: number; findings: number };
  cache: { hits: number; misses: number; note: string };
  fingerprints: { files: number; bytes: number };
  stages: PerformanceStage[];
}

/** Findings so far for a running scan (Phase 12 progressive results). */
export interface PartialFindings {
  job_id: string;
  scan_id: number;
  status: string;
  complete: boolean;
  total_so_far: number;
  by_severity: Record<string, number>;
  findings: Finding[];
  limit: number;
  offset: number;
}

export interface Job {
  job_id: string;
  source: string;
  source_type: string;
  status: JobStatus;
  stage: string | null;
  stages: string[];
  stage_index: number;
  files_scanned: number;
  files_total: number;
  findings_so_far: number;
  elapsed_seconds: number;
  warnings: string[];
  error: ApiErrorBody | null;
  /** How long the current stage has been running (Phase 13). */
  stage_elapsed_seconds?: number | null;
  /** Per-tool progress, once the tools track starts (Phase 13). */
  tools?: JobTool[];
  /** Scan mode (Phase 12) + the checks it skips. */
  mode?: ScanMode;
  skipped_checks?: SkippedCheck[];
}

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Finding {
  index: number;
  tool: string;
  rule_id: string;
  category: string;
  severity: Severity;
  file: string;
  line: number | null;
  col: number | null;
  message: string;
  fix: string | null;
  safe_fix: boolean;
  status: string;
}

export interface ScanResults {
  job_id: string;
  scan_id: string;
  source: string;
  source_type: string;
  /** Scan mode (Phase 12) + what it skipped; full_audit is false
   *  for Quick — the UI must never call a Quick scan a complete
   *  security audit. */
  mode: ScanMode;
  skipped_checks: SkippedCheck[];
  full_audit: boolean;
  files_scanned: number;
  files_total: number;
  files_with_findings: number;
  duration_seconds: number;
  totals: { findings: number };
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_tool: Record<string, number>;
  by_rule: Record<string, number>;
  warnings: string[];
  /** Cache summary (Phase 14) and profiler report (Phase 14) for
   *  the Performance panel; either may be null for old scans. */
  cache?: CacheSummary | null;
  performance?: PerformanceReport | null;
  findings: Finding[];
}

export interface StartScanResponse {
  job_id: string;
  status: string;
  source: string;
}

export interface ApplyResponse {
  applied: boolean;
  finding: number;
  reason: string;
  preview?: string;
}

export interface RescanResponse {
  before_scan_id: string;
  after_scan_id: string;
  mode?: ScanMode;
  resolved: number;
  remaining: number;
  resolved_findings: Finding[];
  remaining_findings: Finding[];
}

/* ---------------- 3D live analysis (Worker B) ---------------- */

/** One event from the persistent event log (codescope/events.py).
 *  `seq` is the per-job monotonic cursor; poll with after=last seq. */
export interface ScanEvent {
  event_id: string;
  job_id: string;
  scan_id: number | null;
  seq: number;
  event_type: string;
  file_id: string | null;
  file_path: string | null;
  language: string | null;
  stage: string | null;
  status: string | null;
  timestamp: string;
  metadata: Record<string, unknown>;
}

export interface EventsResponse {
  job_id: string;
  scan_id: number | null;
  status: string;
  events: ScanEvent[];
  last_event_id: number;
  has_more: boolean;
}

/** One 3D pipeline stage's weighted progress (codescope/progress.py).
 *  fraction null = running with no real metric (indeterminate). */
export interface ProgressStage {
  key: string;
  label: string;
  weight: number;
  status: 'waiting' | 'running' | 'completed' | 'failed';
  fraction: number | null;
  duration_seconds: number | null;
  files_done: number;
  files_total: number;
  detail: Record<string, unknown>;
}

export interface ProgressSnapshot {
  overall_percent: number;
  indeterminate: boolean;
  stages: ProgressStage[];
  failed_stages: string[];
  elapsed_seconds: number | null;
  files_completed: number;
  files_remaining: number;
  files_total: number;
  avg_file_duration_seconds: number | null;
  eta_seconds: number | null;
  weights: Record<string, number>;
}

export type CacheState =
  | 'freshly_analyzed'
  | 'reused_from_cache'
  | 'partially_revalidated'
  | 'skipped'
  | 'failed'
  | string;

export interface LiveFile {
  file_id: string;
  file_path: string;
  language: string | null;
  size: number | null;
  cache_state: CacheState | null;
  status: string;
  stage_status: Record<string, string>;
  findings_count: number;
  duration_seconds: number | null;
  error: string | null;
}

export interface ScanState {
  job_id: string;
  scan_id: number | null;
  source: string;
  source_type: string;
  mode: ScanMode;
  status: JobStatus;
  stage: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  elapsed_seconds: number | null;
  progress: ProgressSnapshot;
  files: LiveFile[];
  tools: JobTool[];
  counts: {
    total_findings: number;
    by_severity: Record<string, number>;
    by_category: Record<string, number>;
    files_with_findings: number;
    files_total: number;
    files_completed: number;
  };
  cache: CacheSummary | null;
  warnings: string[];
  error: ApiErrorBody | null;
  fixes: FixRecord[];
}

export interface AstNode {
  type: string;
  line: number | null;
  col: number | null;
  end_line: number | null;
  children?: AstNode[];
}

export interface AstResponse {
  job_id: string;
  file_path: string;
  language: string | null;
  has_error: boolean;
  error: string | null;
  node_count: number;
  max_depth: number;
  truncated: boolean;
  tree: AstNode | null;
}

export interface FileDetails extends LiveFile {
  name: string;
  history: ScanEvent[];
  findings_preview: Finding[];
}

export type SemanticKind = 'module' | 'function' | 'class' | 'variable' | 'import' | string;

export interface SemanticNode {
  id: string;
  kind: SemanticKind;
  name: string;
  file: string;
  line: number;
}

export interface SemanticEdge {
  kind: 'calls' | 'imports' | 'references' | string;
  from: string | null;
  to: string | null;
  to_name?: string | null;
  file: string;
  line: number;
}

export interface SemanticResponse {
  job_id: string;
  scan_id: number | null;
  file?: string;
  files?: string[];
  nodes: SemanticNode[];
  edges: SemanticEdge[];
  flags: Record<string, Array<Record<string, unknown>>>;
  counts: Record<string, number>;
  truncated: boolean;
}

export interface FindingsQueryResponse {
  job_id: string;
  scan_id: number | null;
  total: number;
  limit: number;
  offset: number;
  findings: Finding[];
}

export type FixStatus =
  | 'pending_approval'
  | 'approved'
  | 'applied'
  | 'verified'
  | 'resolved'
  | 'unresolved'
  | 'failed'
  | string;

export interface FixRecord {
  id: number;
  job_id: string;
  finding_index: number;
  finding_key: string;
  status: FixStatus;
  preview: string;
  created_at: string | null;
  approved_at: string | null;
  applied_at: string | null;
  verification_scan_id: number | null;
  verification_status: string | null;
  detail: Record<string, unknown>;
}

export interface FindingsQueryParams {
  severity?: string;
  category?: string;
  tool?: string;
  language?: string;
  file?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

/**
 * Recover useful error detail when the server returns JSON or an unexpected response body.
 */
async function parseErrorBody(res: Response): Promise<ApiErrorBody> {
  try {
    const body = await res.json();
    if (body && typeof body.error === 'string') return body as ApiErrorBody;
    return { error: `Request failed (${res.status})`, detail: JSON.stringify(body) };
  } catch {
    return { error: `Request failed (${res.status})`, detail: await res.text().catch(() => '') };
  }
}

/** The API (and the whole CodeScope codebase) spells severities with a
 *  capital letter — 'Critical', 'High', 'Medium', 'Low' — and reports
 *  totals as {"total": N}. The UI uses lowercase severities and
 *  totals.findings, so normalize at this boundary: every response that
 *  carries findings goes through here before any component sees it.
 *  (Caught by the real-backend paint check: the results screen showed
 *  0 for every severity because by_severity['high'] is undefined when
 *  the server sent 'High'.) */
/**
 * Map the API severity spelling to a consistent browser filter and badge key.
 */
function normalizeSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'low';
}

/**
 * Adapt one wire record to the display model without losing the index used by fix requests.
 */
function normalizeFinding(raw: Record<string, unknown>): Finding {
  return {
    ...(raw as unknown as Finding),
    severity: normalizeSeverity(raw.severity),
  };
}

/**
 * Adapt the complete server response before results, filters and counts share it.
 */
function normalizeResults(raw: Record<string, unknown>): ScanResults {
  const bySeverity: Record<string, number> = {};
  for (const [k, v] of Object.entries(
    (raw.by_severity as Record<string, number> | undefined) ?? {},
  )) {
    bySeverity[k.toLowerCase()] = v;
  }
  const totals = raw.totals as Record<string, number> | undefined;
  const findings = ((raw.findings as Record<string, unknown>[]) ?? []).map(normalizeFinding);
  return {
    ...(raw as unknown as ScanResults),
    // Phase 12 defaults for results recorded before modes existed.
    mode: (raw.mode as ScanMode) ?? 'standard',
    skipped_checks: (raw.skipped_checks as SkippedCheck[]) ?? [],
    full_audit: (raw.full_audit as boolean | undefined) ?? true,
    totals: { findings: totals?.total ?? totals?.findings ?? findings.length },
    by_severity: bySeverity,
    findings,
  };
}

/**
 * Normalize both sides of the comparison so resolved and remaining rows use the same fields.
 */
function normalizeRescan(raw: Record<string, unknown>): RescanResponse {
  /**
   * Normalize each returned row and treat an absent comparison list as empty.
   */
  const norm = (list: unknown) =>
    ((list as Record<string, unknown>[]) ?? []).map(normalizeFinding);
  return {
    ...(raw as unknown as RescanResponse),
    resolved_findings: norm(raw.resolved_findings),
    remaining_findings: norm(raw.remaining_findings),
  };
}

/**
 * Send the browser-owned body to FastAPI. JSON maps objects, arrays, numbers, booleans and
 * null by value. Network or HTTP failures reject with ApiError.
 */
async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch (err) {
    // Network down / server not running: no HTTP status exists.
    throw new ApiError('Could not reach the CodeScope server', {
      status: null,
      detail: err instanceof Error ? err.message : String(err),
      whatToDo: 'Check that the server is running (python -m codescope serve) and that you are on the same machine or network, then retry.',
      raw: err instanceof Error ? err.message : String(err),
    });
  }
  if (!res.ok) {
    const body = await parseErrorBody(res);
    throw new ApiError(body.error, {
      status: res.status,
      detail: body.detail ?? '',
      whatToDo: body.what_to_do ?? 'Try again, or start a new scan.',
      raw: JSON.stringify(body),
    });
  }
  return (await res.json()) as T;
}

export const api = {
  /**
   * Check API availability without creating a scan.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  health(): Promise<{ status: string }> {
    return request('/api/health');
  },

  /**
   * POST the URL and mode as JSON and return the queued job handle.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  startGithubScan(url: string, mode: ScanMode = 'standard'): Promise<StartScanResponse> {
    return request('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: url, mode }),
    });
  },

  /**
   * POST the File and mode as multipart data. The browser supplies the boundary and the
   * server owns the extracted copy.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  startZipScan(file: File, mode: ScanMode = 'standard'): Promise<StartScanResponse> {
    const form = new FormData();
    form.append('file', file);
    form.append('mode', mode);
    return request('/api/scans', { method: 'POST', body: form });
  },

  /**
   * POST a sample identifier and mode as JSON. FastAPI validates them and returns a job
   * identifier.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  startSampleScan(sample: string, mode: ScanMode = 'standard'): Promise<StartScanResponse> {
    return request('/api/scans/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sample, mode }),
    });
  },

  /**
   * Poll status using the server-issued identifier rather than repeating the submission.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getJob(jobId: string): Promise<Job> {
    return request(`/api/scans/${encodeURIComponent(jobId)}`);
  },

  /** Findings so far for a running scan (progressive results): the
   *  first page + counts. Returns 409 while the scan row does not
   *  exist yet — callers polling during a scan should retry. */
  /**
   * Request a page of findings as the writer commits them. A 409 means the scan row is not
   * ready.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async getPartialFindings(
    jobId: string,
    limit = 10,
    offset = 0,
  ): Promise<PartialFindings> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/findings?limit=${limit}&offset=${offset}`,
    );
    const findings = ((raw.findings as Record<string, unknown>[]) ?? []).map(normalizeFinding);
    const bySeverity: Record<string, number> = {};
    for (const [k, v] of Object.entries(
      (raw.by_severity as Record<string, number> | undefined) ?? {},
    )) {
      bySeverity[k.toLowerCase()] = v;
    }
    return { ...(raw as unknown as PartialFindings), findings, by_severity: bySeverity };
  },

  /**
   * Fetch the completed report and normalize field values for the React views.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async getResults(jobId: string): Promise<ScanResults> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/results`,
    );
    return normalizeResults(raw);
  },

  /** Download a finished scan's results as a file (PDF / JSON / CSV /
   *  Markdown). The filters are the Results screen's current filters:
   *  when any is set, the server exports only the matching findings.
   *  Unlike `request`, this returns a file, not JSON — so the error
   *  body is parsed by hand and the download is triggered with a
   *  real anchor click (a blob URL that never lands is not a
   *  download). The filename comes from the server's
   *  Content-Disposition header. */
  /**
   * Request a filtered export and return browser-managed file data or an API error.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async exportScan(
    jobId: string,
    format: ExportFormat,
    filters: ExportFilters = {},
  ): Promise<void> {
    const params = new URLSearchParams({ format });
    if (filters.severity?.length) params.set('severity', filters.severity.join(','));
    if (filters.tool && filters.tool !== 'all') params.set('tool', filters.tool);
    if (filters.rule && filters.rule !== 'all') params.set('rule', filters.rule);
    if (filters.search?.trim()) params.set('search', filters.search.trim());
    let res: Response;
    try {
      res = await fetch(
        `/api/scans/${encodeURIComponent(jobId)}/export?${params.toString()}`,
      );
    } catch (err) {
      throw new ApiError('Could not reach the CodeScope server', {
        status: null,
        detail: err instanceof Error ? err.message : String(err),
        whatToDo:
          'Check that the server is running (python -m codescope serve) and try the export again.',
        raw: err instanceof Error ? err.message : String(err),
      });
    }
    if (!res.ok) {
      const body = await parseErrorBody(res);
      throw new ApiError(body.error, {
        status: res.status,
        detail: body.detail ?? '',
        whatToDo: body.what_to_do ?? 'Try again, or start a new scan.',
        raw: JSON.stringify(body),
      });
    }
    const blob = await res.blob();
    const header = res.headers.get('content-disposition') ?? '';
    const match = /filename="([^"]+)"/.exec(header);
    const filename = match?.[1] ?? `codescope-${jobId}.${format === 'markdown' ? 'md' : format}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  /**
   * Request the working-copy change by stable finding index.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  applyFix(jobId: string, findingIndex: number): Promise<ApplyResponse> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ finding: findingIndex }),
    });
  },

  /**
   * Request a comparison with the previous scan of this working copy.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async rescan(jobId: string): Promise<RescanResponse> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/rescan`,
      { method: 'POST' },
    );
    return normalizeRescan(raw);
  },

  /**
   * Signal cancellation and return the server’s current job state.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  cancel(jobId: string): Promise<{ status: string }> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
  },

  /* ---- 3D live analysis (Worker B) ---- */

  /** Cursor event stream: poll with after = last_event_id. */
  /**
   * Read the next page of ordered events after the supplied sequence number.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getEvents(jobId: string, after = 0, limit = 200): Promise<EventsResponse> {
    return request(
      `/api/scans/${encodeURIComponent(jobId)}/events?after=${after}&limit=${limit}`,
    );
  },

  /** Full state snapshot (refresh recovery). */
  /**
   * Retrieve materialized file and stage state for refresh recovery.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getState(jobId: string): Promise<ScanState> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/state`);
  },

  /**
   * Fetch the serialized AST for a relative file path. Native node pointers stay on the
   * server.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getFileAst(jobId: string, filePath: string): Promise<AstResponse> {
    const encoded = filePath.split('/').map(encodeURIComponent).join('/');
    return request(`/api/scans/${encodeURIComponent(jobId)}/files/${encoded}/ast`);
  },

  /**
   * Load the selected file’s recorded stage history and finding count.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getFileDetails(jobId: string, filePath: string): Promise<FileDetails> {
    const encoded = filePath.split('/').map(encodeURIComponent).join('/');
    return request(`/api/scans/${encodeURIComponent(jobId)}/files/${encoded}`);
  },

  /**
   * Get graph nodes and edges, optionally limited to a project file.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  getSemantic(jobId: string, file?: string): Promise<SemanticResponse> {
    const q = file ? `?file=${encodeURIComponent(file)}` : '';
    return request(`/api/scans/${encodeURIComponent(jobId)}/semantic${q}`);
  },

  /**
   * Send the filter and pagination fields without changing stored findings.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async queryFindings(
    jobId: string,
    params: FindingsQueryParams = {},
  ): Promise<FindingsQueryResponse> {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') q.set(k, String(v));
    }
    const suffix = q.toString();
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/findings/query${suffix ? `?${suffix}` : ''}`,
    );
    const findings = ((raw.findings as Record<string, unknown>[]) ?? []).map(normalizeFinding);
    return { ...(raw as unknown as FindingsQueryResponse), findings };
  },

  /**
   * Read review decisions attached to this job.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  listFixes(jobId: string): Promise<{ job_id: string; fixes: FixRecord[] }> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/fixes`);
  },

  /**
   * Request a change preview for review without applying it.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  proposeFix(jobId: string, findingIndex: number): Promise<FixRecord> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/fixes/${findingIndex}/propose`, {
      method: 'POST',
    });
  },

  /** Approve returns the fix record directly (unlike apply/verify,
   *  which wrap it in {fix: ...}); normalise both shapes here. */
  /**
   * Record permission for the proposed safe change. The server can reject an invalid
   * transition.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  async approveFix(jobId: string, findingIndex: number): Promise<{ fix: FixRecord }> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/fixes/${findingIndex}/approve`,
      { method: 'POST' },
    );
    if (raw && typeof raw.finding_index === 'number') {
      return { fix: raw as unknown as FixRecord };
    }
    return raw as unknown as { fix: FixRecord };
  },

  /**
   * Apply an approved record only to the isolated working copy.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  applyFixRecord(jobId: string, findingIndex: number): Promise<{ fix: FixRecord }> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/fixes/${findingIndex}/apply`, {
      method: 'POST',
    });
  },

  /**
   * Start the second analysis pass that checks whether the selected finding remains.
   * @returns A promise for the decoded response. Request errors reject with ApiError.
   */
  verifyFix(jobId: string, findingIndex: number): Promise<{ fix: FixRecord }> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/fixes/${findingIndex}/verify`, {
      method: 'POST',
    });
  },
};

/** Validate a GitHub repo URL before anything is sent. Returns the problem
 *  in plain words, or null when the URL looks right. */
/**
 * Return a local validation message for unsupported repository addresses before any request
 * is sent.
 */
export function validateGithubUrl(raw: string): string | null {
  const url = raw.trim();
  if (!url) return 'Enter a GitHub repository URL to scan.';
  if (!/^https:\/\//i.test(url)) {
    return 'The URL must start with https:// — for example https://github.com/owner/repo';
  }
  const m = url.match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(\.git)?\/?$/i);
  if (!m) {
    return 'That does not look like a repository URL. Use the form https://github.com/owner/repo (owner and repository name, nothing after it).';
  }
  if (m[1].toLowerCase() === 'settings' || m[1].toLowerCase() === 'orgs') {
    return 'That is a GitHub settings page, not a repository. Use https://github.com/owner/repo';
  }
  return null;
}

/** Validate a ZIP file before upload. Returns the problem, or null. */
export const MAX_ZIP_BYTES = 50 * 1024 * 1024; // 50 MB

/**
 * Reject missing, oversized or incorrectly named uploads before constructing multipart data.
 */
export function validateZipFile(file: File): string | null {
  const name = file.name.toLowerCase();
  if (!name.endsWith('.zip')) {
    return `"${file.name}" is not a .zip file. Upload a ZIP archive of your project folder.`;
  }
  if (file.size === 0) {
    return `"${file.name}" is empty (0 bytes). Upload a ZIP that contains your project files.`;
  }
  if (file.size > MAX_ZIP_BYTES) {
    return `"${file.name}" is ${(file.size / 1024 / 1024).toFixed(1)} MB — the limit is 50 MB. Remove large folders (node_modules, .git, build output) and re-zip.`;
  }
  return null;
}

/**
 * Scale the byte count for a readable size label without changing the stored count.
 */
export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/**
 * Turn elapsed time into a compact duration for scan summaries.
 */
export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}
