import type { Job, JobTool } from '../api';
import { formatDuration } from '../api';

interface ProgressScreenProps {
  job: Job;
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

export default function ProgressScreen({ job, cancelling, onCancel }: ProgressScreenProps) {
  const stages = job.stages ?? [];
  const totalStages = stages.length;
  const doneStages = Math.min(job.stage_index, totalStages);
  const progressPct =
    totalStages > 0 ? Math.round((doneStages / totalStages) * 100) : 0;

  const cancelled = job.status === 'cancelled' || job.status === 'cancelling';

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
      </p>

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
