// CodeScope API client — talks to the FastAPI server on the same origin
// under /api. Every call either returns parsed data or throws an ApiError
// carrying the server's {error, detail, what_to_do} body (or a plain-words
// network error when the server cannot be reached at all).

export interface ApiErrorBody {
  error: string;
  detail?: string;
  what_to_do?: string;
}

export class ApiError extends Error {
  readonly status: number | null;
  readonly detail: string;
  readonly whatToDo: string;
  readonly raw: string;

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
  resolved: number;
  remaining: number;
  resolved_findings: Finding[];
  remaining_findings: Finding[];
}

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
function normalizeSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'low';
}

function normalizeFinding(raw: Record<string, unknown>): Finding {
  return {
    ...(raw as unknown as Finding),
    severity: normalizeSeverity(raw.severity),
  };
}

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
    totals: { findings: totals?.total ?? totals?.findings ?? findings.length },
    by_severity: bySeverity,
    findings,
  };
}

function normalizeRescan(raw: Record<string, unknown>): RescanResponse {
  const norm = (list: unknown) =>
    ((list as Record<string, unknown>[]) ?? []).map(normalizeFinding);
  return {
    ...(raw as unknown as RescanResponse),
    resolved_findings: norm(raw.resolved_findings),
    remaining_findings: norm(raw.remaining_findings),
  };
}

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
  health(): Promise<{ status: string }> {
    return request('/api/health');
  },

  startGithubScan(url: string): Promise<StartScanResponse> {
    return request('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: url }),
    });
  },

  startZipScan(file: File): Promise<StartScanResponse> {
    const form = new FormData();
    form.append('file', file);
    return request('/api/scans', { method: 'POST', body: form });
  },

  startSampleScan(sample: string): Promise<StartScanResponse> {
    return request('/api/scans/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sample }),
    });
  },

  getJob(jobId: string): Promise<Job> {
    return request(`/api/scans/${encodeURIComponent(jobId)}`);
  },

  async getResults(jobId: string): Promise<ScanResults> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/results`,
    );
    return normalizeResults(raw);
  },

  applyFix(jobId: string, findingIndex: number): Promise<ApplyResponse> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ finding: findingIndex }),
    });
  },

  async rescan(jobId: string): Promise<RescanResponse> {
    const raw = await request<Record<string, unknown>>(
      `/api/scans/${encodeURIComponent(jobId)}/rescan`,
      { method: 'POST' },
    );
    return normalizeRescan(raw);
  },

  cancel(jobId: string): Promise<{ status: string }> {
    return request(`/api/scans/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
  },
};

/** Validate a GitHub repo URL before anything is sent. Returns the problem
 *  in plain words, or null when the URL looks right. */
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

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}
