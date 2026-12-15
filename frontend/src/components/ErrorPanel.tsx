/** Renders an actionable error and optional retry or reset callbacks supplied by App and the result views. */
import { useState } from 'react';
import type { ApiError } from '../api';

interface ErrorPanelProps {
  /** Short plain-words title, e.g. "Scan failed". */
  title: string;
  /** What happened, in plain words. */
  whatHappened: string;
  /** Why it happened, if known. */
  why?: string;
  /** What the user should do next. */
  whatToDo?: string;
  /** The underlying error, shown in the expandable technical section. */
  error?: ApiError | Error | null;
  /** Label for the retry button; omit to hide it. */
  retryLabel?: string;
  onRetry?: () => void;
  onStartOver?: () => void;
}

/**
 * The one error panel used for ANY failure in the app: bad input, submit
 * errors, a failed scan, a refused fix, a failed re-scan, or the server
 * being unreachable. It always explains what happened, why, and what to
 * do — and never leaves a blank screen or a stuck spinner behind.
 */
/**
 * Renders an actionable error and optional retry or reset callbacks supplied by App and the
 * result views.
 */
export default function ErrorPanel({
  title,
  whatHappened,
  why,
  whatToDo,
  error,
  retryLabel,
  onRetry,
  onStartOver,
}: ErrorPanelProps) {
  const [showDetail, setShowDetail] = useState(false);

  const apiError = error instanceof Error && 'status' in error ? (error as ApiError) : null;
  const technical =
    apiError?.raw ||
    (error ? `${error.name}: ${error.message}` : '') ||
    '';

  return (
    <section className="error-panel" role="alert" aria-live="assertive">
      <div className="error-icon" aria-hidden="true">!</div>
      <div className="error-body">
        <h2>{title}</h2>
        <p className="error-what">{whatHappened}</p>
        {why ? (
          <p>
            <strong>Why:</strong> {why}
          </p>
        ) : null}
        {whatToDo ? (
          <p>
            <strong>What to do:</strong> {whatToDo}
          </p>
        ) : null}

        {technical ? (
          <div className="tech-detail">
            <button
              type="button"
              className="link-button"
              aria-expanded={showDetail}
              onClick={() => setShowDetail((v) => !v)}
            >
              {showDetail ? 'Hide technical detail' : 'Show technical detail'}
            </button>
            {showDetail ? <pre>{technical}</pre> : null}
          </div>
        ) : null}

        <div className="error-actions">
          {onRetry ? (
            <button type="button" className="btn btn-primary" onClick={onRetry}>
              {retryLabel ?? 'Retry'}
            </button>
          ) : null}
          {onStartOver ? (
            <button type="button" className="btn" onClick={onStartOver}>
              Start over
            </button>
          ) : null}
        </div>
      </div>
    </section>
  );
}
