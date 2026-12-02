import type { Job, JobTool, PartialFindings } from '../api';
import { MODE_INFO, formatDuration } from '../api';

interface ProgressScreenProps {
  job: Job;
  /** Findings so far for the running scan (Phase 12 progressive
   *  results) — null until the first poll returns. */
  partial?: PartialFindings | null;
  /** True while the cancel request is in flight ("Cancelling…"). */
  cancelling: boolean;
  onCancel: () => void;
}

const TOOL_DISPLAY_NAMES: Record<string, string> = {
  semgrep: 'Semgrep',
  trivy: 'Trivy',
  gitleaks: 'Gitleaks',
  ruff: 'Ruff',
  biome: 'Biome',
  lizard: 'Lizard',
  jscpd: 'jscpd',
  osv: 'OSV',
};

const TOOL_STATUS_LABELS: Record<JobTool['status'], string> = {
  pending: 'Waiting',
  running: 'Running',
  done: 'Done',
  cached: 'Done (cached)',
  timeout: 'Timed out',
  skipped: 'Skipped',
  error: 'Error',
  cancelled: 'Cancelled',
};

function toolDisplayName(tool: string): string {
  return TOOL_DISPLAY_NAMES[tool] ?? tool;
}

export default function ProgressScreen({ job, partial, cancelling, onCancel }: ProgressScreenProps) {
  const stages = job.stages ?? [];
  const totalStages = stages.length;
  const doneStages = Math.min(job.stage_index, totalStages);
  const progressPct =
    totalStages > 0 ? Math.round((doneStages / totalStages) * 100) : 0;

  const cancelled = job.status === 'cancelled' || job.status === 'cancelling';
  const mode = job.mode ?? 'standard';
  const skipped = job.skipped_checks ?? [];
  // Live severity counts from the partial endpoint (more precise
  // than findings_so_far: they only count findings actually stored).
  const liveBySeverity = partial?.by_severity ?? {};
  const liveTotal = partial?.total_so_far ?? 0;

  return (
    <section className="card progress-card" aria-live="polite">
      <h2>
        {cancelled
          ? 'Scan cancelled'
          : job.status === 'queued'
            ? 'Scan queued'
            : 'Scanning…'}
      </h2>
      <p className="scan-source">
        <strong>Source:</strong> {job.source}
        {' · '}
        <strong>Mode:</strong> {MODE_INFO[mode].label}
      </p>

      {mode === 'quick' ? (
        <div className="coverage-box" role="note">
          <strong>Quick scan — not a complete security audit.</strong>
          <p>
            This scan checks the own rules, Ruff and Biome only. It does{' '}
            <em>not</em> check:
          </p>
          {skipped.length > 0 ? (
            <ul>
              {skipped.map((s) => (
                <li key={s.check}>{s.label}</li>
              ))}
            </ul>
          ) : (
            <p>{MODE_INFO.quick.detail}</p>
          )}
          <p>Run a Standard scan for the full check.</p>
        </div>
      ) : null}

      <div
        className="progress-bar"
        role="progressbar"
        aria-valuenow={progressPct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Scan progress"
      >
        <div className="progress-fill" style={{ width: `${progressPct}%` }} />
      </div>

      <ol className="stage-list">
        {stages.map((stage, i) => {
          const state =
            i < doneStages ? 'done' : i === doneStages && !cancelled ? 'current' : 'future';
          return (
            <li key={`${stage}-${i}`} className={`stage stage-${state}`}>
              <span className="stage-mark" aria-hidden="true">
                {state === 'done' ? '✓' : state === 'current' ? <span className="spinner spinner-small" /> : '·'}
              </span>
              <span className="stage-name">{stage}</span>
              <span className="stage-state">
                {state === 'done' ? 'Done' : state === 'current' ? 'In progress' : 'Waiting'}
              </span>
            </li>
          );
        })}
        {stages.length === 0 ? (
          <li className="stage stage-current">
            <span className="stage-mark" aria-hidden="true">
              <span className="spinner spinner-small" />
            </span>
            <span className="stage-name">{job.stage ?? 'Starting scan…'}</span>
          </li>
        ) : null}
      </ol>

      <dl className="progress-stats">
        <div>
          <dt>Elapsed</dt>
          <dd>{formatDuration(job.elapsed_seconds)}</dd>
        </div>
        <div>
          <dt>Files scanned</dt>
          <dd>
            {job.files_scanned}
            {job.files_total > 0 ? ` / ${job.files_total}` : ''}
          </dd>
        </div>
        <div>
          <dt>Findings so far</dt>
          <dd>{job.findings_so_far}</dd>
        </div>
      </dl>

      {job.tools && job.tools.length > 0 ? (
        <div className="tools-box">
          <h3>External tools</h3>
          <ol className="tool-list">
            {job.tools.map((tool) => (
              <li key={tool.tool} className={`tool tool-${tool.status}`}>
                <span className="tool-mark" aria-hidden="true">
                  {tool.status === 'done' || tool.status === 'cached'
                    ? '✓'
                    : tool.status === 'running'
                      ? <span className="spinner spinner-small" />
                      : tool.status === 'timeout' || tool.status === 'error'
                        ? '!'
                        : '·'}
                </span>
                <span className="tool-name">{toolDisplayName(tool.tool)}</span>
                <span className="tool-state">
                  {TOOL_STATUS_LABELS[tool.status]}
                  {tool.elapsed_seconds != null
                    ? ` · ${formatDuration(tool.elapsed_seconds)}`
                    : ''}
                  {tool.status === 'cached' && tool.cached_findings != null
                    ? ` · ${tool.cached_findings} cached`
                    : ''}
                  {tool.reason ? ` · ${tool.reason}` : ''}
                </span>
              </li>
            ))}
          </ol>
        </div>
      ) : null}

      {job.warnings.length > 0 ? (
        <div className="warnings-box">
          <strong>Warnings</strong>
          <ul>
            {job.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {partial && liveTotal > 0 ? (
        <div className="partial-box" aria-live="polite">
          <h3>Findings so far — {liveTotal}</h3>
          <p className="muted">
            Findings appear here as the scan finds them; the full results
            replace this list when the scan finishes.
          </p>
          <dl className="progress-stats">
            {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <div key={sev}>
                <dt>{sev[0].toUpperCase() + sev.slice(1)}</dt>
                <dd>{liveBySeverity[sev] ?? 0}</dd>
              </div>
            ))}
          </dl>
          <ol className="partial-list">
            {partial.findings.map((f) => (
              <li key={f.index}>
                <span className={`severity-badge severity-${f.severity}`}>
                  {f.severity[0].toUpperCase() + f.severity.slice(1)}
                </span>{' '}
                <span className="file-cell">{f.file}:{f.line ?? '—'}</span>{' '}
                <span className="rule-id">{f.rule_id}</span> — {f.message}
              </li>
            ))}
          </ol>
          {liveTotal > partial.findings.length ? (
            <p className="muted">
              Showing {partial.findings.length} of {liveTotal} findings so far.
            </p>
          ) : null}
        </div>
      ) : null}

      {!cancelled ? (
        <button type="button" className="btn btn-danger" disabled={cancelling} onClick={onCancel}>
          {cancelling ? (
            <>
              <span className="spinner" aria-hidden="true" /> Cancelling…
            </>
          ) : (
            'Cancel scan'
          )}
        </button>
      ) : (
        <p className="cancel-note">
          {job.status === 'cancelling'
            ? 'Cancelling… the scan stops right away — any running tool is killed, not left to finish.'
            : 'Scan cancelled. Nothing was changed in your project.'}
        </p>
      )}
    </section>
  );
}
