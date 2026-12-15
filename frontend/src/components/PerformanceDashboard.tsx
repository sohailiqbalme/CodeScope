/** Renders mode coverage, timing, cache and memory data from the selected scan for App and ResultsScreen. */
import type { ScanResults } from '../api';

interface PerformanceDashboardProps {
  results: ScanResults | null;
}

const MODE_LABEL: Record<string, string> = {
  quick: 'Quick',
  standard: 'Standard',
  deep: 'Deep',
};

/**
 * Format measured milliseconds consistently across short and long stages.
 */
function formatMs(ms: number | null | undefined): string {
  if (ms == null) return 'not recorded';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/**
 * Convert profiler KiB into MiB for the memory display.
 */
function formatMib(kib: number | null | undefined): string {
  if (kib == null) return 'not recorded';
  return `${(kib / 1024).toFixed(0)} MiB`;
}

/**
 * Scale the byte count for a readable size label without changing the stored count.
 */
function formatBytes(n: number | null | undefined): string {
  if (n == null) return 'not recorded';
  return `${n.toLocaleString()} B`;
}

/**
 * Renders mode coverage, timing, cache and memory data from the selected scan for App and
 * ResultsScreen.
 */
export default function PerformanceDashboard({ results }: PerformanceDashboardProps) {
  if (results === null) {
    return (
      <section className="card" aria-label="Performance">
        <h2>Performance</h2>
        <p className="muted">Run a scan to see performance data.</p>
      </section>
    );
  }

  const perf = results.performance ?? null;
  const cache = results.cache ?? null;

  if (perf === null) {
    return (
      <section className="card" aria-label="Performance">
        <h2>Performance</h2>
        <p className="scan-source">
          <strong>Mode:</strong> {MODE_LABEL[results.mode] ?? results.mode}
        </p>
        <p className="muted">No profiler data was recorded for this scan.</p>
        {results.mode === 'quick' ? (
          <div className="coverage-box" role="note">
            <strong>Quick scan — not a complete security audit.</strong>
            {(results.skipped_checks ?? []).length > 0 ? (
              <>
                <p>This scan did not check:</p>
                <ul>
                  {results.skipped_checks.map((s) => (
                    <li key={s.check}>{s.label}</li>
                  ))}
                </ul>
              </>
            ) : null}
            <p>Run a Standard scan for the full check.</p>
          </div>
        ) : null}
      </section>
    );
  }

  const stages = perf.stages ?? [];
  const hitRate =
    cache?.hit_rate != null ? `${Math.round(cache.hit_rate * 100)}%` : 'not recorded';
  const perfCache = perf.cache ?? null;

  return (
    <section className="card performance-dashboard" aria-label="Performance">
      <h2>Performance</h2>
      <p className="scan-source">
        <strong>Mode:</strong> {MODE_LABEL[results.mode] ?? results.mode}
        {' · '}
        <strong>Source:</strong> {perf.source || results.source}
      </p>

      <dl className="progress-stats">
        <div>
          <dt>Total duration</dt>
          <dd>{formatMs(perf.total_duration_ms)}</dd>
        </div>
        <div>
          <dt>Peak memory</dt>
          <dd>{formatMib(perf.peak_rss_kib)}</dd>
        </div>
        <div>
          <dt>Files</dt>
          <dd>{perf.totals?.files ?? 'not recorded'}</dd>
        </div>
        <div>
          <dt>Bytes scanned</dt>
          <dd>{perf.totals?.bytes != null ? formatBytes(perf.totals.bytes) : 'not recorded'}</dd>
        </div>
        <div>
          <dt>Findings</dt>
          <dd>{perf.totals?.findings ?? 'not recorded'}</dd>
        </div>
      </dl>

      <h3>Cache</h3>
      {cache || perfCache ? (
        <dl className="progress-stats">
          <div>
            <dt>Cache hits</dt>
            <dd>{cache?.hits ?? perfCache?.hits ?? 'not recorded'}</dd>
          </div>
          <div>
            <dt>Cache misses</dt>
            <dd>{cache?.misses ?? perfCache?.misses ?? 'not recorded'}</dd>
          </div>
          <div>
            <dt>Hit rate</dt>
            <dd>{hitRate}</dd>
          </div>
          {cache ? (
            <>
              <div>
                <dt>Files reused</dt>
                <dd>{cache.reused}</dd>
              </div>
              <div>
                <dt>Files analyzed</dt>
                <dd>{cache.analyzed}</dd>
              </div>
            </>
          ) : null}
        </dl>
      ) : (
        <p className="muted">No cache data was recorded for this scan.</p>
      )}

      <h3>Mode coverage</h3>
      {results.mode === 'quick' ? (
        <div className="coverage-box" role="note">
          <strong>Quick scan — not a complete security audit.</strong>
          {(results.skipped_checks ?? []).length > 0 ? (
            <>
              <p>This scan did not check:</p>
              <ul>
                {results.skipped_checks.map((s) => (
                  <li key={s.check}>{s.label}</li>
                ))}
              </ul>
            </>
          ) : (
            <p>No skipped checks were listed for this scan.</p>
          )}
          <p>Run a Standard scan for the full check.</p>
        </div>
      ) : (
        <p className="muted">
          {results.mode === 'deep'
            ? 'Deep scan — every check ran, with every tool re-validated from scratch (no cached tool results reused).'
            : 'Standard scan — every check ran.'}
          {(results.skipped_checks ?? []).length > 0 ? (
            <>
              {' '}
              Skipped checks:
              <ul>
                {results.skipped_checks.map((s) => (
                  <li key={s.check}>{s.label}</li>
                ))}
              </ul>
            </>
          ) : null}
        </p>
      )}

      <h3>Per-stage timings</h3>
      {stages.length === 0 ? (
        <p className="muted">No per-stage timings were recorded for this scan.</p>
      ) : (
        <table className="perf-table">
          <thead>
            <tr>
              <th scope="col">Stage</th>
              <th scope="col">Time</th>
              <th scope="col">Files</th>
              <th scope="col">Bytes</th>
              <th scope="col">Findings</th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody>
            {stages.map((s) => (
              <tr key={s.name}>
                <td className="file-cell">{s.name}</td>
                <td>{formatMs(s.duration_ms)}</td>
                <td>{s.files ?? 'not recorded'}</td>
                <td>{s.bytes != null ? formatBytes(s.bytes) : 'not recorded'}</td>
                <td>{s.findings ?? 'not recorded'}</td>
                <td>{s.status || 'not recorded'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
