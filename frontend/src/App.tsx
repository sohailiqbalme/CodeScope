import { useEffect, useRef, useState } from 'react';
import { api, ApiError } from './api';
import type { Job, PartialFindings, ScanMode, ScanResults } from './api';
import ErrorPanel from './components/ErrorPanel';
import InputScreen from './components/InputScreen';
import ProgressScreen from './components/ProgressScreen';
import ResultsScreen from './components/ResultsScreen';

type Screen = 'input' | 'progress' | 'results';

interface AppError {
  title: string;
  whatHappened: string;
  why?: string;
  whatToDo?: string;
  error?: Error | null;
  retryLabel?: string;
}

type Theme = 'light' | 'dark';

/** localStorage key for the current job id (Phase 13 re-attach). */
const STORED_JOB_ID_KEY = 'codescope-job-id';

function rememberJob(jobId: string) {
  try {
    localStorage.setItem(STORED_JOB_ID_KEY, jobId);
  } catch {
    // localStorage unavailable — a refresh just loses the re-attach.
  }
}

function forgetJob() {
  try {
    localStorage.removeItem(STORED_JOB_ID_KEY);
  } catch {
    // Ignore persistence failures.
  }
}

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem('codescope-theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // localStorage unavailable — fall through to system preference.
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export default function App() {
  const [screen, setScreen] = useState<Screen>('input');
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [job, setJob] = useState<Job | null>(null);
  const [results, setResults] = useState<ScanResults | null>(null);
  /** The selected scan mode (Phase 12), kept on the input screen. */
  const [mode, setMode] = useState<ScanMode>('standard');
  /** Findings so far for the running scan (Phase 12 progressive
   *  results) — polled alongside the job status, cleared on done. */
  const [partial, setPartial] = useState<PartialFindings | null>(null);
  const [appError, setAppError] = useState<AppError | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submittingSample, setSubmittingSample] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [serverDown, setServerDown] = useState(false);
  const [serverDownDismissed, setServerDownDismissed] = useState(false);
  const lastSubmitRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('codescope-theme', theme);
    } catch {
      // Ignore persistence failures; the theme still applies for this visit.
    }
  }, [theme]);

  // One health check on load so a dead server is visible before the user
  // fills in a form. It never blocks the page: the input screen renders
  // regardless, and the banner can be dismissed.
  useEffect(() => {
    let alive = true;
    api
      .health()
      .then(() => {
        if (alive) setServerDown(false);
      })
      .catch(() => {
        if (alive) setServerDown(true);
      });
    return () => {
      alive = false;
    };
  }, []);

  // Re-attach to the previous job after a refresh (Phase 13): the job
  // is persisted server-side, so a reload resumes watching it instead
  // of losing the scan. A finished job restores its results; a failed
  // job shows the failure panel once, then forgets the id.
  useEffect(() => {
    let alive = true;
    let stored: string | null = null;
    try {
      stored = localStorage.getItem(STORED_JOB_ID_KEY);
    } catch {
      stored = null;
    }
    if (!stored) return;
    api
      .getJob(stored)
      .then((next) => {
        if (!alive) return;
        if (next.status === 'done') {
          setJob(next);
          return api.getResults(next.job_id).then((res) => {
            if (!alive) return;
            setResults(res);
            setScreen('results');
          });
        }
        if (next.status === 'failed') {
          const e = next.error;
          forgetJob();
          setAppError({
            title: 'Scan failed',
            whatHappened:
              'The scan stopped before finishing, so there are no results to show.',
            why: e?.detail || e?.error || 'The server reported a failure without a reason.',
            whatToDo: e?.what_to_do ?? 'Check the source and try again, or start a new scan.',
            error: new ApiError(e?.error ?? 'Scan failed', {
              detail: e?.detail,
              whatToDo: e?.what_to_do,
              raw: JSON.stringify(e ?? {}),
            }),
            retryLabel: 'Try again',
          });
          setScreen('input');
          return;
        }
        // queued / running / cancelling / cancelled: resume watching.
        setJob(next);
        setScreen('progress');
      })
      .catch(() => {
        // Unknown job (or the server forgot it): drop the stale id and
        // stay on the input screen.
        if (alive) forgetJob();
      });
    return () => {
      alive = false;
    };
  }, []);

  /** Poll the job every second while it runs; ends in results, a failure
   *  panel, or a cancelled state — never a stuck spinner. The partial
   *  findings are polled in the same tick, so findings appear as they
   *  arrive instead of only when the scan finishes (Phase 12). */
  useEffect(() => {
    if (screen !== 'progress' || !job) return;
    if (job.status !== 'queued' && job.status !== 'running' && job.status !== 'cancelling') return;

    const timer = setInterval(() => {
      api
        .getJob(job.job_id)
        .then((next) => {
          setJob(next);
          if (next.status === 'done') {
            setPartial(null);
            api
              .getResults(next.job_id)
              .then((res) => {
                setResults(res);
                setScreen('results');
              })
              .catch((err) => {
                setAppError({
                  title: 'Scan finished, but results could not be loaded',
                  whatHappened:
                    'The scan completed, but the results could not be fetched, so there is nothing to show yet.',
                  why: err instanceof Error ? err.message : String(err),
                  whatToDo:
                    'Wait a few seconds and retry loading the results. If it keeps failing, start a new scan.',
                  error: err instanceof Error ? err : null,
                  retryLabel: 'Retry loading results',
                });
                setScreen('input');
              });
          } else if (next.status === 'failed') {
            const e = next.error;
            setPartial(null);
            forgetJob();
            setAppError({
              title: 'Scan failed',
              whatHappened:
                'The scan stopped before finishing, so there are no results to show.',
              why: e?.detail || e?.error || 'The server reported a failure without a reason.',
              whatToDo: e?.what_to_do ?? 'Check the source and try again, or start a new scan.',
              error: new ApiError(e?.error ?? 'Scan failed', {
                detail: e?.detail,
                whatToDo: e?.what_to_do,
                raw: JSON.stringify(e ?? {}),
              }),
              retryLabel: 'Try again',
            });
            setScreen('input');
          }
        })
        .catch((err) => {
          setAppError({
            title: 'Lost contact with the server',
            whatHappened:
              'The scan may still be running, but this page can no longer reach the server to check on it.',
            why: err instanceof Error ? err.message : String(err),
            whatToDo:
              'Check that the server is still running, then retry. If the scan finished, start a new scan to see fresh results.',
            error: err instanceof Error ? err : null,
            retryLabel: 'Retry',
          });
          setScreen('input');
        });
      // Progressive results: findings so far, in the same tick as the
      // status poll. A 409 here just means the scan row does not
      // exist yet — ignore it and retry on the next tick.
      api.getPartialFindings(job.job_id, 10, 0).then(setPartial).catch(() => undefined);
    }, 1000);

    return () => clearInterval(timer);
  }, [screen, job]);

  async function submit(start: () => Promise<{ job_id: string; status: string; source: string }>) {
    setSubmitting(true);
    setAppError(null);
    try {
      const res = await start();
      setServerDown(false);
      rememberJob(res.job_id);
      setJob({
        job_id: res.job_id,
        source: res.source,
        source_type: '',
        status: res.status === 'queued' ? 'queued' : 'running',
        stage: null,
        stages: [],
        stage_index: 0,
        files_scanned: 0,
        files_total: 0,
        findings_so_far: 0,
        elapsed_seconds: 0,
        warnings: [],
        error: null,
        mode,
        skipped_checks: [],
      });
      setPartial(null);
      setScreen('progress');
      // Fetch the real job record immediately so stages appear at once.
      api.getJob(res.job_id).then(setJob).catch(() => undefined);
    } catch (err) {
      const e = err instanceof ApiError ? err : null;
      setAppError({
        title: 'Could not start the scan',
        whatHappened:
          'The scan was not started. Nothing was uploaded or changed.',
        why: e?.detail || (err instanceof Error ? err.message : String(err)),
        whatToDo: e?.whatToDo || 'Check the input and try again.',
        error: err instanceof Error ? err : null,
        retryLabel: 'Retry',
      });
    } finally {
      setSubmitting(false);
      setSubmittingSample(null);
    }
  }

  function handleGithub(url: string) {
    const run = () => void submit(() => api.startGithubScan(url, mode));
    lastSubmitRef.current = run;
    run();
  }

  function handleZip(file: File) {
    const run = () => void submit(() => api.startZipScan(file, mode));
    lastSubmitRef.current = run;
    run();
  }

  function handleSample(sample: string) {
    setSubmittingSample(sample);
    const run = () => void submit(() => api.startSampleScan(sample, mode));
    lastSubmitRef.current = run;
    run();
  }

  async function handleCancel() {
    if (!job) return;
    setCancelling(true);
    try {
      await api.cancel(job.job_id);
      setJob((j) => (j ? { ...j, status: 'cancelling' } : j));
    } catch (err) {
      // A failed cancel is not fatal: the scan keeps running and polling
      // continues. Say so plainly instead of leaving the button spinning.
      setAppError({
        title: 'Could not cancel the scan',
        whatHappened:
          'The cancel request failed, so the scan is still running. You can try cancelling again.',
        why: err instanceof Error ? err.message : String(err),
        whatToDo: 'Press Cancel again, or wait for the scan to finish.',
        error: err instanceof Error ? err : null,
      });
    } finally {
      setCancelling(false);
    }
  }

  function resetToInput() {
    forgetJob();
    setJob(null);
    setResults(null);
    setPartial(null);
    setAppError(null);
    setCancelling(false);
    setScreen('input');
  }

  const jobCancelled = job && (job.status === 'cancelled' || job.status === 'cancelling');

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">CS</span>
          <div>
            <span className="brand-name">CodeScope</span>
            <span className="brand-tag">Whole-project static analysis</span>
          </div>
        </div>
        <button
          type="button"
          className="btn theme-toggle"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        >
          {theme === 'dark' ? 'Light mode' : 'Dark mode'}
        </button>
      </header>

      {serverDown && !serverDownDismissed ? (
        <div className="server-banner" role="alert">
          <span>
            <strong>Cannot reach the CodeScope server.</strong> Scans will not start until it
            is running — start it with <code>python -m codescope serve</code>.
          </span>
          <button
            type="button"
            className="link-button"
            onClick={() => setServerDownDismissed(true)}
          >
            Dismiss
          </button>
        </div>
      ) : null}

      <main className="app-main">
        {appError ? (
          <ErrorPanel
            title={appError.title}
            whatHappened={appError.whatHappened}
            why={appError.why}
            whatToDo={appError.whatToDo}
            error={appError.error}
            retryLabel={appError.retryLabel}
            onRetry={() => {
              setAppError(null);
              lastSubmitRef.current?.();
            }}
            onStartOver={resetToInput}
          />
        ) : null}

        {screen === 'input' && !appError ? (
          <InputScreen
            onGithub={handleGithub}
            onZip={handleZip}
            onSample={handleSample}
            submitting={submitting}
            submittingSample={submittingSample}
            mode={mode}
            onModeChange={setMode}
          />
        ) : null}

        {screen === 'progress' && job ? (
          <>
            <ProgressScreen job={job} partial={partial} cancelling={cancelling} onCancel={() => void handleCancel()} />
            {jobCancelled ? (
              <div className="cancel-actions">
                <button type="button" className="btn btn-primary" onClick={resetToInput}>
                  Start a new scan
                </button>
              </div>
            ) : null}
          </>
        ) : null}

        {screen === 'results' && results ? (
          <ResultsScreen results={results} onNewScan={resetToInput} />
        ) : null}
      </main>

      <footer className="app-footer">
        <span>CodeScope — static analysis only. Your code is never executed.</span>
      </footer>
    </div>
  );
}
