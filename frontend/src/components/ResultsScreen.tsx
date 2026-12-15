/** Turns completed scan data into counts, filters and downloads. Calls api.ts for working-copy fixes and rescans. */
import { Fragment, useMemo, useState } from 'react';
import { api, formatDuration } from '../api';
import type { ExportFormat, Finding, PerformanceStage, RescanResponse, ScanResults, Severity } from '../api';
import ErrorPanel from './ErrorPanel';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

const MODE_LABEL: Record<string, string> = {
  quick: 'Quick',
  standard: 'Standard',
  deep: 'Deep',
};

/** The four export formats, in the order the menu shows them. */
const EXPORT_OPTIONS: { format: ExportFormat; label: string; note: string }[] = [
  { format: 'pdf', label: 'PDF report', note: 'Printable report to hand in' },
  { format: 'json', label: 'JSON', note: 'Complete machine-readable result' },
  { format: 'csv', label: 'CSV', note: 'One row per finding, opens in Excel' },
  { format: 'markdown', label: 'Markdown', note: 'Readable report for documents' },
];

/**
 * Convert profiler KiB into MiB for the memory display.
 */
function formatMib(kib: number): string {
  return `${(kib / 1024).toFixed(0)} MiB`;
}

/**
 * Format measured milliseconds consistently across short and long stages.
 */
function formatMs(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/** The Performance panel (Phase 14): per-stage timings from the
 *  profiler report already carried on the results, cache stats, and
 *  mode coverage. Shows the longest stages first; the full stage
 *  list is in the perf-scan-<id>.json report next to the database. */
/**
 * Render measured stage and cache data beside the finished report.
 */
function PerformancePanel({ results }: { results: ScanResults }) {
  const perf = results.performance;
  const cache = results.cache;
  const stages: PerformanceStage[] = perf?.stages ?? [];
  const longest = [...stages]
    .filter((s) => s.duration_ms > 0)
    .sort((a, b) => b.duration_ms - a.duration_ms)
    .slice(0, 12);
  const hitRate =
    cache?.hit_rate != null ? `${Math.round(cache.hit_rate * 100)}%` : '—';
  return (
    <section className="card perf-card" aria-label="Performance">
      <h3>Performance</h3>
      <p className="scan-source">
        <strong>Mode:</strong> {MODE_LABEL[results.mode] ?? results.mode}
        {' · '}
        <strong>Finished in:</strong> {formatDuration(results.duration_seconds)}
        {perf ? (
          <>
            {' · '}
            <strong>Peak memory:</strong> {formatMib(perf.peak_rss_kib)}
          </>
        ) : null}
      </p>
      {cache ? (
        <dl className="progress-stats">
          <div>
            <dt>Cache hit rate</dt>
            <dd>{hitRate}</dd>
          </div>
          <div>
            <dt>Files reused</dt>
            <dd>{cache.reused}</dd>
          </div>
          <div>
            <dt>Files analyzed</dt>
            <dd>{cache.analyzed}</dd>
          </div>
          <div>
            <dt>Tool findings reused</dt>
            <dd>{cache.tool_cached ?? 0}</dd>
          </div>
          <div>
            <dt>Warm reuse</dt>
            <dd>{cache.warm_reuse ? `Yes (scan ${cache.warm_reuse_scan_id})` : 'No'}</dd>
          </div>
        </dl>
      ) : null}
      {results.mode === 'quick' ? (
        <div className="coverage-box" role="note">
          <strong>Quick scan — not a complete security audit.</strong>
          <p>This scan did not check:</p>
          <ul>
            {(results.skipped_checks ?? []).map((s) => (
              <li key={s.check}>{s.label}</li>
            ))}
          </ul>
          <p>Run a Standard scan for the full check.</p>
        </div>
      ) : (
        <p className="muted">
          {results.mode === 'deep'
            ? 'Deep scan — every check ran, with every tool re-validated from scratch (no cached tool results reused).'
            : 'Standard scan — every check ran.'}
        </p>
      )}
      {longest.length > 0 ? (
        <>
          <h4>Longest stages</h4>
          <table className="perf-table">
            <thead>
              <tr>
                <th scope="col">Stage</th>
                <th scope="col">Time</th>
                <th scope="col">Files</th>
                <th scope="col">Findings</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {longest.map((s) => (
                <tr key={s.name}>
                  <td className="file-cell">{s.name}</td>
                  <td>{formatMs(s.duration_ms)}</td>
                  <td>{s.files}</td>
                  <td>{s.findings}</td>
                  <td>{s.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">
            Showing the {longest.length} longest of {stages.length} stages
            {perf ? ` · total ${formatMs(perf.total_duration_ms)}` : ''}.
          </p>
        </>
      ) : (
        <p className="muted">No per-stage timings were recorded for this scan.</p>
      )}
    </section>
  );
}

interface ResultsScreenProps {
  results: ScanResults;
  onNewScan: () => void;
}

type ApplyState = 'idle' | 'applying' | 'applied' | 'refused';

/**
 * Turns completed scan data into counts, filters and downloads. Calls api.ts for
 * working-copy fixes and rescans.
 */
export default function ResultsScreen({ results, onNewScan }: ResultsScreenProps) {
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set());
  const [toolFilter, setToolFilter] = useState('all');
  const [ruleFilter, setRuleFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const [dismissed, setDismissed] = useState<Set<number>>(new Set());
  const [applyState, setApplyState] = useState<Record<number, ApplyState>>({});
  const [applyNote, setApplyNote] = useState<Record<number, string>>({});
  const [rescanning, setRescanning] = useState(false);
  const [rescanResult, setRescanResult] = useState<RescanResponse | null>(null);
  const [rescanError, setRescanError] = useState<Error | null>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [exportError, setExportError] = useState<Error | null>(null);
  const [exportErrorFormat, setExportErrorFormat] = useState<ExportFormat>('pdf');

  const counts = useMemo(() => {
    const bySev: Record<string, number> = {};
    for (const s of SEVERITIES) bySev[s] = results.by_severity?.[s] ?? 0;
    return bySev;
  }, [results]);

  const total = results.totals?.findings ?? results.findings.length;

  const tools = useMemo(
    () => Object.keys(results.by_tool ?? {}).sort(),
    [results],
  );
  const rules = useMemo(
    () => Object.keys(results.by_rule ?? {}).sort(),
    [results],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return results.findings.filter((f) => {
      if (sevFilter.size > 0 && !sevFilter.has(f.severity)) return false;
      if (toolFilter !== 'all' && f.tool !== toolFilter) return false;
      if (ruleFilter !== 'all' && f.rule_id !== ruleFilter) return false;
      if (q && !`${f.file} ${f.message}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [results, sevFilter, toolFilter, ruleFilter, search]);

  /**
   * Update the selected severity set so both the table and export use the same restriction.
   */
  function toggleSev(s: Severity) {
    setSevFilter((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  }

  /**
   * Change only the selected row’s disclosure state, preserving the other open details.
   */
  function toggleExpanded(index: number) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(index)) next.delete(index);
      else next.add(index);
      return next;
    });
  }

  /**
   * Request the working-copy change by stable finding index.
   */
  async function applyFix(f: Finding) {
    setApplyState((p) => ({ ...p, [f.index]: 'applying' }));
    setApplyNote((p) => ({ ...p, [f.index]: '' }));
    try {
      const res = await api.applyFix(results.job_id, f.index);
      if (res.applied) {
        setApplyState((p) => ({ ...p, [f.index]: 'applied' }));
        setApplyNote((p) => ({
          ...p,
          [f.index]: 'Fix applied — re-scan to verify.',
        }));
      } else {
        setApplyState((p) => ({ ...p, [f.index]: 'refused' }));
        setApplyNote((p) => ({
          ...p,
          [f.index]: res.reason || 'The fix was not applied.',
        }));
      }
    } catch (err) {
      setApplyState((p) => ({ ...p, [f.index]: 'refused' }));
      setApplyNote((p) => ({
        ...p,
        [f.index]:
          err instanceof Error ? `Could not apply the fix: ${err.message}` : 'Could not apply the fix.',
      }));
    }
  }

  /**
   * Request a fresh comparison against the current working copy and refresh the visible
   * report.
   */
  async function doRescan() {
    setRescanning(true);
    setRescanError(null);
    setRescanResult(null);
    try {
      const res = await api.rescan(results.job_id);
      setRescanResult(res);
    } catch (err) {
      setRescanError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setRescanning(false);
    }
  }

  /** Download the results in one of the four formats. The server
   *  gets the screen's current filters, so the file holds exactly
   *  the findings shown — and says so when filters are active. */
  /**
   * Download the active format with the current filters. Release temporary browser URLs
   * after use.
   */
  async function doExport(format: ExportFormat) {
    setExportMenuOpen(false);
    setExporting(format);
    setExportError(null);
    setExportErrorFormat(format);
    try {
      await api.exportScan(results.job_id, format, {
        severity: [...sevFilter],
        tool: toolFilter,
        rule: ruleFilter,
        search,
      });
    } catch (err) {
      setExportError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setExporting(null);
    }
  }

  const filtersActive =
    sevFilter.size > 0 || toolFilter !== 'all' || ruleFilter !== 'all' || search.trim() !== '';

  /**
   * Express a group count relative to its display maximum while guarding against an empty
   * scale.
   */
  function barWidth(value: number, max: number): string {
    return max > 0 ? `${Math.round((value / max) * 100)}%` : '0%';
  }

  const maxSev = Math.max(1, ...SEVERITIES.map((s) => counts[s] ?? 0));
  const categoryEntries = Object.entries(results.by_category ?? {}).sort((a, b) => b[1] - a[1]);
  const maxCat = Math.max(1, ...categoryEntries.map(([, v]) => v));
  const toolEntries = Object.entries(results.by_tool ?? {}).sort((a, b) => b[1] - a[1]);
  const ruleEntries = Object.entries(results.by_rule ?? {}).sort((a, b) => b[1] - a[1]);

  if (rescanError) {
    return (
      <ErrorPanel
        title="Re-scan failed"
        whatHappened="The re-scan did not run, so the results below are from the previous scan and are unchanged."
        why={rescanError.message}
        whatToDo="Check the server is still running and try the re-scan again, or start a new scan."
        error={rescanError}
        retryLabel="Retry re-scan"
        onRetry={() => {
          setRescanError(null);
          void doRescan();
        }}
        onStartOver={onNewScan}
      />
    );
  }

  return (
    <div className="results-screen">
      <section className="results-head">
        <h2>Scan results</h2>
        <p className="scan-source">
          <strong>Source:</strong> {results.source} · {MODE_LABEL[results.mode] ?? results.mode} scan · finished in {formatDuration(results.duration_seconds)}
        </p>
        <div className="results-actions">
          <button type="button" className="btn btn-primary" disabled={rescanning} onClick={() => void doRescan()}>
            {rescanning ? (
              <>
                <span className="spinner" aria-hidden="true" /> Re-scanning…
              </>
            ) : (
              'Re-scan'
            )}
          </button>
          <button type="button" className="btn" onClick={onNewScan}>
            Start a new scan
          </button>
          <div className="export-menu">
            <button
              type="button"
              className="btn"
              disabled={exporting !== null}
              aria-expanded={exportMenuOpen}
              aria-haspopup="menu"
              onClick={() => setExportMenuOpen((v) => !v)}
            >
              {exporting !== null ? (
                <>
                  <span className="spinner" aria-hidden="true" /> Exporting…
                </>
              ) : (
                'Export ▾'
              )}
            </button>
            {exportMenuOpen ? (
              <div className="export-menu-list" role="menu" aria-label="Export formats">
                {EXPORT_OPTIONS.map((opt) => (
                  <button
                    key={opt.format}
                    type="button"
                    role="menuitem"
                    className="export-menu-item"
                    onClick={() => void doExport(opt.format)}
                  >
                    <span className="export-menu-label">{opt.label}</span>
                    <span className="export-menu-note">{opt.note}</span>
                  </button>
                ))}
                {filtersActive ? (
                  <p className="export-menu-foot">
                    Exports the {filtered.length} findings currently shown.
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
      </section>

      {exportError ? (
        <ErrorPanel
          title="Export failed"
          whatHappened="The results file could not be downloaded, so nothing was saved. The results on this page are unchanged."
          why={exportError.message}
          whatToDo="Check the server is still running and try the export again."
          error={exportError}
          retryLabel="Retry export"
          onRetry={() => void doExport(exportErrorFormat)}
        />
      ) : null}

      {results.warnings.length > 0 ? (
        <div className="warnings-box" role="note">
          <strong>Warnings — please read</strong>
          <ul>
            {results.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <PerformancePanel results={results} />

      {rescanResult ? (
        <section className="card rescan-card" aria-live="polite">
          <h3>Re-scan complete</h3>
          <p className="rescan-summary">
            <strong>{rescanResult.resolved} resolved</strong>,{' '}
            <strong>{rescanResult.remaining} remaining</strong>
          </p>
          <div className="rescan-lists">
            <div>
              <h4>Resolved ({rescanResult.resolved})</h4>
              {rescanResult.resolved_findings.length === 0 ? (
                <p className="muted">No findings were resolved by the fixes.</p>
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
        </section>
      ) : null}

      <section className="summary-cards" aria-label="Summary">
        <div className="summary-card summary-total">
          <span className="summary-number">{total}</span>
          <span className="summary-label">Total findings</span>
        </div>
        {SEVERITIES.map((s) => (
          <div key={s} className={`summary-card summary-${s}`}>
            <span className="summary-number">{counts[s] ?? 0}</span>
            <span className="summary-label">{SEVERITY_LABEL[s]}</span>
          </div>
        ))}
        <div className="summary-card">
          <span className="summary-number">{results.files_scanned}</span>
          <span className="summary-label">Files scanned</span>
        </div>
        <div className="summary-card">
          <span className="summary-number">{results.files_total}</span>
          <span className="summary-label">Files in project</span>
        </div>
        <div className="summary-card">
          <span className="summary-number">{results.files_with_findings}</span>
          <span className="summary-label">Files with findings</span>
        </div>
      </section>

      {total === 0 ? (
        <section className="card empty-state" aria-live="polite">
          <h3>No findings — this project is clean</h3>
          <p>
            CodeScope checked {results.files_scanned} of {results.files_total} files in{' '}
            {formatDuration(results.duration_seconds)} and found nothing to report.
          </p>
        </section>
      ) : (
        <>
          <div className="breakdown-grid">
            <section className="card" aria-label="Findings by severity">
              <h3>By severity</h3>
              {SEVERITIES.map((s) => (
                <div key={s} className="bar-row">
                  <span className="bar-label">{SEVERITY_LABEL[s]}</span>
                  <span className="bar-track">
                    <span className={`bar-fill bar-${s}`} style={{ width: barWidth(counts[s] ?? 0, maxSev) }} />
                  </span>
                  <span className="bar-value">{counts[s] ?? 0}</span>
                </div>
              ))}
            </section>
            <section className="card" aria-label="Findings by category">
              <h3>By category</h3>
              {categoryEntries.length === 0 ? (
                <p className="muted">No categories reported.</p>
              ) : (
                categoryEntries.map(([cat, n]) => (
                  <div key={cat} className="bar-row">
                    <span className="bar-label">{cat}</span>
                    <span className="bar-track">
                      <span className="bar-fill bar-category" style={{ width: barWidth(n, maxCat) }} />
                    </span>
                    <span className="bar-value">{n}</span>
                  </div>
                ))
              )}
            </section>
          </div>

          <div className="breakdown-grid">
            <section className="card" aria-label="Findings by tool">
              <h3>By tool</h3>
              {toolEntries.length === 0 ? (
                <p className="muted">No tools reported.</p>
              ) : (
                <ul className="count-list">
                  {toolEntries.map(([tool, n]) => (
                    <li key={tool}>
                      <span>{tool}</span>
                      <span className="count-badge">{n}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section className="card" aria-label="Findings by rule">
              <h3>By rule</h3>
              {ruleEntries.length === 0 ? (
                <p className="muted">No rules reported.</p>
              ) : (
                <ul className="count-list">
                  {ruleEntries.map(([rule, n]) => (
                    <li key={rule}>
                      <span>{rule}</span>
                      <span className="count-badge">{n}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <section className="card filters-card" aria-label="Filter findings">
            <div className="severity-chips" role="group" aria-label="Filter by severity">
              {SEVERITIES.map((s) => (
                <button
                  key={s}
                  type="button"
                  className={sevFilter.has(s) ? `chip chip-${s} chip-active` : `chip chip-${s}`}
                  aria-pressed={sevFilter.has(s)}
                  onClick={() => toggleSev(s)}
                >
                  {SEVERITY_LABEL[s]} ({counts[s] ?? 0})
                </button>
              ))}
              {sevFilter.size > 0 ? (
                <button type="button" className="link-button" onClick={() => setSevFilter(new Set())}>
                  Clear severity filter
                </button>
              ) : null}
            </div>
            <div className="filters-row">
              <label>
                Tool
                <select value={toolFilter} onChange={(e) => setToolFilter(e.target.value)}>
                  <option value="all">All tools</option>
                  {tools.map((t) => (
                    <option key={t} value={t}>
                      {t} ({results.by_tool[t]})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Rule
                <select value={ruleFilter} onChange={(e) => setRuleFilter(e.target.value)}>
                  <option value="all">All rules</option>
                  {rules.map((r) => (
                    <option key={r} value={r}>
                      {r} ({results.by_rule[r]})
                    </option>
                  ))}
                </select>
              </label>
              <label className="search-label">
                Search file or message
                <input
                  type="search"
                  className="input"
                  placeholder="e.g. main.py or SQL injection"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </label>
            </div>
            <p className="filter-count" aria-live="polite">
              Showing {filtered.length} of {total} findings
              {dismissed.size > 0 ? ` · ${dismissed.size} dismissed` : ''}
            </p>
          </section>

          <section className="card findings-card" aria-label="Findings">
            {filtered.length === 0 ? (
              <p className="empty-state-inline">
                No findings match these filters. Clear a filter or change the search to see more.
              </p>
            ) : (
              <table className="findings-table">
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">File</th>
                    <th scope="col">Line</th>
                    <th scope="col">Rule</th>
                    <th scope="col">Message</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => {
                    const isOpen = expanded.has(f.index);
                    const isDismissed = dismissed.has(f.index);
                    const state = applyState[f.index] ?? 'idle';
                    return (
                      <Fragment key={f.index}>
                        <tr className={isDismissed ? 'row-dismissed' : undefined}>
                          <td>
                            <span className={`severity-badge severity-${f.severity}`}>
                              {SEVERITY_LABEL[f.severity]}
                            </span>
                            {isDismissed ? <span className="dismissed-tag">Dismissed</span> : null}
                          </td>
                          <td className="file-cell">{f.file}</td>
                          <td>{f.line ?? '—'}</td>
                          <td>
                            <span className="rule-id">{f.rule_id}</span>
                            <span className="tool-name">{f.tool}</span>
                          </td>
                          <td>
                            <button
                              type="button"
                              className="link-button message-toggle"
                              aria-expanded={isOpen}
                              onClick={() => toggleExpanded(f.index)}
                            >
                              {f.message}
                            </button>
                          </td>
                          <td className="row-actions">
                            {f.safe_fix ? (
                              <button
                                type="button"
                                className="btn btn-small"
                                disabled={state === 'applying' || state === 'applied'}
                                onClick={() => void applyFix(f)}
                              >
                                {state === 'applying' ? (
                                  <>
                                    <span className="spinner spinner-small" aria-hidden="true" /> Applying…
                                  </>
                                ) : state === 'applied' ? (
                                  'Applied ✓'
                                ) : (
                                  'Apply fix'
                                )}
                              </button>
                            ) : (
                              <span className="manual-fix">Manual fix</span>
                            )}
                            <button
                              type="button"
                              className="btn btn-small btn-ghost"
                              disabled={isDismissed}
                              onClick={() =>
                                setDismissed((prev) => new Set(prev).add(f.index))
                              }
                            >
                              {isDismissed ? 'Dismissed' : 'Dismiss'}
                            </button>
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr className="finding-detail-row">
                            <td colSpan={6}>
                              <div className="finding-detail">
                                <p>
                                  <strong>Message:</strong> {f.message}
                                </p>
                                <p>
                                  <strong>Location:</strong> {f.file}
                                  {f.line != null ? `, line ${f.line}` : ''}
                                  {f.col != null ? `, column ${f.col}` : ''} · {f.category}
                                </p>
                                {f.fix ? (
                                  <p>
                                    <strong>Suggested fix:</strong> {f.fix}
                                  </p>
                                ) : (
                                  <p className="muted">
                                    No automatic fix is suggested for this finding — fix it by hand.
                                  </p>
                                )}
                                {!f.safe_fix ? (
                                  <p className="muted">
                                    This fix is not marked safe, so CodeScope will not apply it
                                    automatically. Follow the suggestion above by hand.
                                  </p>
                                ) : null}
                                {applyNote[f.index] ? (
                                  <p
                                    className={
                                      state === 'applied' ? 'apply-note apply-ok' : 'apply-note apply-bad'
                                    }
                                    role="status"
                                  >
                                    {applyNote[f.index]}
                                  </p>
                                ) : null}
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
    </div>
  );
}
