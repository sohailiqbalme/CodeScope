/** Queries filtered rows through api.ts and turns explicit review actions into proposal, approval, apply and verification requests. */
import { useEffect, useMemo, useState } from 'react';
import { api, ApiError } from '../api';
import type { Finding, FixRecord, RescanResponse, Severity } from '../api';
import ErrorPanel from './ErrorPanel';

interface FindingsViewProps {
  jobId: string;
  initialFile?: string | null;
}

const PAGE_SIZE = 50;

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

/** Plain-words label for a fix record status. */
/**
 * Translate the persisted review state into the label shown beside the selected finding.
 */
function fixStatusLabel(status: string): string {
  switch (status) {
    case 'pending_approval':
      return 'Pending Approval';
    case 'approved':
      return 'Approved';
    case 'applied':
      return 'Applied';
    case 'verified':
      return 'Verified';
    default:
      return status;
  }
}

/** Verification outcome label from the fix record's verification_status. */
/**
 * Distinguish a verified resolution from a pending, failed or unresolved check.
 */
function verificationLabel(fix: FixRecord | null): string | null {
  if (!fix || !fix.verification_status) return null;
  switch (fix.verification_status) {
    case 'running':
      return 'Verification Running';
    case 'resolved':
      return 'Resolved';
    case 'unresolved':
      return 'Unresolved';
    case 'failed':
      return 'Failed';
    default:
      return fix.verification_status;
  }
}

/**
 * Queries filtered rows through api.ts and turns explicit review actions into proposal,
 * approval, apply and verification requests.
 */
export default function FindingsView({ jobId, initialFile }: FindingsViewProps) {
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [tool, setTool] = useState('');
  const [language, setLanguage] = useState('');
  const [file, setFile] = useState(initialFile ?? '');
  const [q, setQ] = useState('');
  const [offset, setOffset] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);
  const [total, setTotal] = useState(0);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [fix, setFix] = useState<FixRecord | null>(null);
  const [fixBusy, setFixBusy] = useState(false);
  const [fixError, setFixError] = useState<string | null>(null);
  const [rescanBusy, setRescanBusy] = useState(false);
  const [rescanResult, setRescanResult] = useState<RescanResponse | null>(null);
  const [rescanError, setRescanError] = useState<string | null>(null);

  const filters = useMemo(
    () => ({ severity, category, tool, language, file, q }),
    [severity, category, tool, language, file, q],
  );

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    api
      .queryFindings(jobId, { ...filters, limit: PAGE_SIZE, offset })
      .then((res) => {
        if (!alive) return;
        setFindings(res.findings);
        setTotal(res.total);
      })
      .catch((err) => {
        if (alive) setError(err instanceof Error ? err : new Error(String(err)));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [jobId, filters, offset, reloadTick]);

  // Filter options come from the findings on the current page — there is
  // no separate endpoint listing categories, tools or languages.
  const categories = useMemo(
    () => [...new Set(findings.map((f) => f.category))].sort(),
    [findings],
  );
  const tools = useMemo(() => [...new Set(findings.map((f) => f.tool))].sort(), [findings]);

  /**
   * Return to the first page whenever the filter changes the result set.
   */
  function resetPage() {
    setOffset(0);
  }

  /**
   * Read the stored decision for the selected row. A new finding can have no proposal yet.
   */
  async function loadFix(finding: Finding) {
    setFix(null);
    setFixError(null);
    setRescanResult(null);
    setRescanError(null);
    try {
      const res = await api.listFixes(jobId);
      const existing =
        res.fixes.find((r) => r.finding_index === finding.index) ?? null;
      setFix(existing);
    } catch {
      // No fix record yet is fine — the workflow starts at Propose.
      setFix(null);
    }
  }

  /**
   * Update the detail pane for the chosen record without re-running the scan.
   */
  function handleSelect(f: Finding) {
    setSelected(f);
    void loadFix(f);
  }

  /**
   * Run only the requested review transition and surface a refusal without silently
   * advancing.
   */
  async function runFixStep(
    step: 'propose' | 'approve' | 'apply' | 'verify',
    label: string,
  ) {
    if (!selected) return;
    setFixBusy(true);
    setFixError(null);
    try {
      if (step === 'propose') {
        const record = await api.proposeFix(jobId, selected.index);
        setFix(record);
      } else if (step === 'approve') {
        const res = await api.approveFix(jobId, selected.index);
        setFix(res.fix);
      } else if (step === 'apply') {
        const res = await api.applyFixRecord(jobId, selected.index);
        setFix(res.fix);
      } else {
        const res = await api.verifyFix(jobId, selected.index);
        setFix(res.fix);
      }
    } catch (err) {
      const e = err instanceof ApiError ? err : null;
      setFixError(
        e?.detail
          ? `${label} failed: ${e.message} — ${e.detail}`
          : `${label} failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setFixBusy(false);
    }
  }

  /**
   * Refresh evidence for the applied change without losing the current review context.
   */
  async function runVerificationRescan() {
    setRescanBusy(true);
    setRescanError(null);
    setRescanResult(null);
    try {
      const res = await api.rescan(jobId);
      setRescanResult(res);
    } catch (err) {
      setRescanError(err instanceof Error ? err.message : String(err));
    } finally {
      setRescanBusy(false);
    }
  }

  const verification = verificationLabel(fix);
  const canPropose = fix === null;
  const canApprove = fix?.status === 'pending_approval';
  const canApply = fix?.status === 'approved';
  const canVerify = fix?.status === 'applied';

  if (error) {
    return (
      <ErrorPanel
        title="Could not load findings"
        whatHappened="The findings list could not be loaded, so there is nothing to show."
        why={error.message}
        whatToDo="Check the server is still running and try again."
        error={error}
        retryLabel="Retry"
        onRetry={() => setReloadTick((t) => t + 1)}
      />
    );
  }

  return (
    <section className="card findings-view" aria-label="Findings">
      <h2>Findings</h2>
      <p className="muted">
        Every finding from the scan, searchable and filterable. Fixes apply to the working copy
        only — the original project files are never changed.
      </p>

      <div className="filters-card findings-filters">
        <div className="filters-row">
          <label>
            Severity
            <select
              className="input"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                resetPage();
              }}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <label>
            Category
            <select
              className="input"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                resetPage();
              }}
            >
              <option value="">All categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </label>
          <label>
            Tool
            <select
              className="input"
              value={tool}
              onChange={(e) => {
                setTool(e.target.value);
                resetPage();
              }}
            >
              <option value="">All tools</option>
              {tools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="filters-row">
          <label>
            Language
            <select
              className="input"
              value={language}
              onChange={(e) => {
                setLanguage(e.target.value);
                resetPage();
              }}
            >
              <option value="">All languages</option>
              <option value="python">Python</option>
              <option value="javascript">JavaScript</option>
              <option value="typescript">TypeScript</option>
            </select>
          </label>
          <label>
            File
            <input
              type="text"
              className="input"
              placeholder="e.g. src/main.py"
              value={file}
              onChange={(e) => {
                setFile(e.target.value);
                resetPage();
              }}
            />
          </label>
          <label className="search-label">
            Search
            <input
              type="search"
              className="input"
              placeholder="Search messages, rules, files"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                resetPage();
              }}
            />
          </label>
        </div>
        <p className="filter-count" aria-live="polite">
          {loading
            ? 'Loading findings…'
            : `Showing ${findings.length} of ${total} findings`}
        </p>
      </div>

      {loading ? (
        <p className="muted" aria-live="polite">
          <span className="spinner" aria-hidden="true" /> Loading findings…
        </p>
      ) : findings.length === 0 ? (
        <p className="empty-state-inline">
          No findings match these filters. Clear a filter or change the search to see more.
        </p>
      ) : (
        <div className="findings-layout">
          <div className="findings-list-wrap">
            <table className="findings-table">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">File</th>
                  <th scope="col">Line</th>
                  <th scope="col">Message</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr
                    key={f.index}
                    className={selected?.index === f.index ? 'row-selected' : undefined}
                    onClick={() => handleSelect(f)}
                  >
                    <td>
                      <span className={`severity-badge severity-${f.severity}`}>
                        {SEVERITY_LABEL[f.severity]}
                      </span>
                    </td>
                    <td className="file-cell">{f.file}</td>
                    <td>{f.line ?? '—'}</td>
                    <td>
                      <button
                        type="button"
                        className="link-button message-toggle"
                        onClick={() => handleSelect(f)}
                      >
                        {f.message}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="pagination">
              <button
                type="button"
                className="btn btn-small"
                disabled={offset === 0 || loading}
                onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              >
                Previous
              </button>
              <span className="muted" aria-live="polite">
                Page {Math.floor(offset / PAGE_SIZE) + 1} of{' '}
                {Math.max(1, Math.ceil(total / PAGE_SIZE))}
              </span>
              <button
                type="button"
                className="btn btn-small"
                disabled={offset + PAGE_SIZE >= total || loading}
                onClick={() => setOffset((o) => o + PAGE_SIZE)}
              >
                Next
              </button>
            </div>
          </div>

          {selected ? (
            <aside className="finding-detail-panel" aria-live="polite">
              <h3>Finding {selected.index}</h3>
              <dl className="detail-list">
                <div>
                  <dt>Finding ID</dt>
                  <dd>{selected.index}</dd>
                </div>
                <div>
                  <dt>File</dt>
                  <dd>
                    <span className="file-cell">{selected.file}</span>
                  </dd>
                </div>
                <div>
                  <dt>Line</dt>
                  <dd>
                    {selected.line ?? 'Not recorded'}
                    {selected.col != null ? `, column ${selected.col}` : ''}
                  </dd>
                </div>
                <div>
                  <dt>Severity</dt>
                  <dd>
                    <span className={`severity-badge severity-${selected.severity}`}>
                      {SEVERITY_LABEL[selected.severity]}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt>Category</dt>
                  <dd>{selected.category}</dd>
                </div>
                <div>
                  <dt>Tool</dt>
                  <dd>{selected.tool}</dd>
                </div>
                <div>
                  <dt>Rule</dt>
                  <dd>
                    <span className="rule-id">{selected.rule_id}</span>
                  </dd>
                </div>
                <div>
                  <dt>Message</dt>
                  <dd>{selected.message}</dd>
                </div>
                <div>
                  <dt>Suggested fix</dt>
                  <dd>{selected.fix ?? 'No automatic fix is suggested — fix it by hand.'}</dd>
                </div>
                <div>
                  <dt>Safe fix</dt>
                  <dd>{selected.safe_fix ? 'Yes' : 'No — not applied automatically'}</dd>
                </div>
                <div>
                  <dt>Status</dt>
                  <dd>{selected.status}</dd>
                </div>
              </dl>

              <div className="fix-workflow">
                <h4>Fix workflow</h4>
                <p className="muted">
                  Each step needs a click. Nothing is applied automatically.
                </p>
                {fix ? (
                  <>
                    <p>
                      <strong>Fix status:</strong> {fixStatusLabel(fix.status)}
                      {verification ? ` · Verification: ${verification}` : ''}
                    </p>
                    {fix.preview ? (
                      <p>
                        <strong>Preview (redacted):</strong>
                        <span className="fix-preview">{fix.preview}</span>
                      </p>
                    ) : null}
                  </>
                ) : (
                  <p className="muted">No fix has been proposed for this finding yet.</p>
                )}
                <div className="fix-buttons">
                  <button
                    type="button"
                    className="btn btn-small btn-primary"
                    disabled={!canPropose || fixBusy}
                    onClick={() => void runFixStep('propose', 'Propose')}
                  >
                    Propose fix
                  </button>
                  <button
                    type="button"
                    className="btn btn-small"
                    disabled={!canApprove || fixBusy}
                    onClick={() => void runFixStep('approve', 'Approve')}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="btn btn-small"
                    disabled={!canApply || fixBusy}
                    onClick={() => void runFixStep('apply', 'Apply')}
                  >
                    Apply
                  </button>
                  <button
                    type="button"
                    className="btn btn-small"
                    disabled={!canVerify || fixBusy}
                    onClick={() => void runFixStep('verify', 'Verify')}
                  >
                    Verify
                  </button>
                </div>
                {fixBusy ? (
                  <p className="muted" aria-live="polite">
                    <span className="spinner spinner-small" aria-hidden="true" /> Working…
                  </p>
                ) : null}
                {fixError ? (
                  <p className="apply-note apply-bad" role="alert">
                    {fixError}
                  </p>
                ) : null}
                {canVerify || fix?.status === 'applied' || fix?.verification_status ? (
                  <div className="verification-rescan">
                    <button
                      type="button"
                      className="btn btn-small"
                      disabled={rescanBusy}
                      onClick={() => void runVerificationRescan()}
                    >
                      {rescanBusy ? 'Re-scanning…' : 'Run verification rescan'}
                    </button>
                    {rescanError ? (
                      <p className="apply-note apply-bad" role="alert">
                        Re-scan failed: {rescanError}
                      </p>
                    ) : null}
                    {rescanResult ? (
                      <div className="rescan-lists">
                        <div>
                          <h4>Resolved ({rescanResult.resolved})</h4>
                          {rescanResult.resolved_findings.length === 0 ? (
                            <p className="muted">Nothing was resolved by the fix.</p>
                          ) : (
                            <ul>
                              {rescanResult.resolved_findings.map((f) => (
                                <li key={`r-${f.index}`}>
                                  {f.file}:{f.line ?? '?'} — {f.message}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                        <div>
                          <h4>Remaining ({rescanResult.remaining})</h4>
                          {rescanResult.remaining_findings.length === 0 ? (
                            <p className="muted">Nothing remains — the project is clean.</p>
                          ) : (
                            <ul>
                              {rescanResult.remaining_findings.map((f) => (
                                <li key={`m-${f.index}`}>
                                  {f.file}:{f.line ?? '?'} — {f.message}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
              <button
                type="button"
                className="btn btn-small btn-ghost"
                onClick={() => setSelected(null)}
              >
                Close detail
              </button>
            </aside>
          ) : (
            <p className="muted">Click a finding to see its detail and fix workflow.</p>
          )}
        </div>
      )}
    </section>
  );
}
