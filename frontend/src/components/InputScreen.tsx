/** Validates repository URLs and ZIP selections. Sends the chosen source, sample and mode back to App through callbacks. */
import { useRef, useState } from 'react';
import { MODE_INFO, SCAN_MODES, formatBytes, validateGithubUrl, validateZipFile } from '../api';
import type { ScanMode } from '../api';

interface InputScreenProps {
  /** Called with a ready-to-send GitHub URL. */
  onGithub: (url: string) => void;
  /** Called with a validated ZIP file. */
  onZip: (file: File) => void;
  /** Called with one of the bundled sample names. */
  onSample: (sample: string) => void;
  /** True while a scan is being submitted (button shows a spinner). */
  submitting: boolean;
  /** Which sample (if any) is currently being submitted. */
  submittingSample: string | null;
  /** The selected scan mode (Phase 12). */
  mode: ScanMode;
  /** Called when the user picks another scan mode. */
  onModeChange: (mode: ScanMode) => void;
}

const SAMPLES = [
  { id: 'sample-python', label: 'Try sample-python', hint: 'Python project with common issues' },
  { id: 'sample-js', label: 'Try sample-js', hint: 'JavaScript project with common issues' },
  { id: 'sample-deps', label: 'Try sample-deps', hint: 'Project with dependency problems' },
];

/**
 * Validates repository URLs and ZIP selections. Sends the chosen source, sample and mode
 * back to App through callbacks.
 */
export default function InputScreen({ onGithub, onZip, onSample, submitting, submittingSample, mode, onModeChange }: InputScreenProps) {
  const [url, setUrl] = useState('');
  const [urlError, setUrlError] = useState<string | null>(null);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [zipError, setZipError] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  /**
   * Validate a dropped or selected file and store either the candidate or its explanation.
   */
  function pickZip(file: File | undefined | null) {
    if (!file) return;
    const problem = validateZipFile(file);
    if (problem) {
      setZipFile(null);
      setZipError(problem);
      return;
    }
    setZipError(null);
    setZipFile(file);
  }

  /**
   * Validate the address before handing it to the parent submission callback.
   */
  function submitGithub() {
    const problem = validateGithubUrl(url);
    if (problem) {
      setUrlError(problem);
      return;
    }
    setUrlError(null);
    onGithub(url.trim());
  }

  return (
    <div className="input-screen">
      <section className="hero">
        <h1>Scan your code. Fix what matters.</h1>
        <p className="hero-sub">
          CodeScope runs static analysis over a whole project — duplicated code, security
          issues, bad patterns, dependency problems — and shows you exactly where each
          one is and how to fix it.
        </p>
        <p className="hero-note">
          Static analysis only — your code is never executed.
        </p>
      </section>

      <section className="card mode-card" aria-labelledby="mode-heading">
        <h2 id="mode-heading">Scan mode</h2>
        <p className="card-hint">
          How thorough should the scan be? Standard is the full check; Quick is faster
          but skips the security and dependency checks.
        </p>
        <div className="mode-options" role="radiogroup" aria-label="Scan mode">
          {SCAN_MODES.map((m) => (
            <label key={m} className={mode === m ? 'mode-option mode-option-selected' : 'mode-option'}>
              <input
                type="radio"
                name="scan-mode"
                value={m}
                checked={mode === m}
                onChange={() => onModeChange(m)}
              />
              <span className="mode-option-label">{MODE_INFO[m].label}</span>
              <span className="mode-option-summary">{MODE_INFO[m].summary}</span>
            </label>
          ))}
        </div>
        <p className="mode-detail">{MODE_INFO[mode].detail}</p>
      </section>

      <div className="input-grid">
        <section className="card" aria-labelledby="github-heading">
          <h2 id="github-heading">Scan a GitHub repository</h2>
          <p className="card-hint">Paste the URL of a public repository.</p>
          <label className="field-label" htmlFor="github-url">
            Repository URL
          </label>
          <input
            id="github-url"
            type="url"
            className={urlError ? 'input input-error' : 'input'}
            placeholder="https://github.com/owner/repo"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (urlError) setUrlError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') submitGithub();
            }}
            aria-invalid={!!urlError}
            aria-describedby={urlError ? 'github-url-error' : undefined}
            autoComplete="off"
            spellCheck={false}
          />
          {urlError ? (
            <p className="field-error" id="github-url-error" role="alert">
              {urlError}
            </p>
          ) : null}
          <button
            type="button"
            className="btn btn-primary btn-block"
            disabled={submitting}
            onClick={submitGithub}
          >
            {submitting ? (
              <>
                <span className="spinner" aria-hidden="true" /> Starting scan…
              </>
            ) : (
              'Start Scan'
            )}
          </button>
        </section>

        <section className="card" aria-labelledby="zip-heading">
          <h2 id="zip-heading">Or upload a ZIP</h2>
          <p className="card-hint">Upload a .zip of your project folder (max 50 MB).</p>
          <div
            className={dragOver ? 'dropzone dropzone-over' : 'dropzone'}
            role="button"
            tabIndex={0}
            aria-label="Drop a ZIP file here, or press Enter to choose one"
            onClick={() => fileInputRef.current?.click()}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              pickZip(e.dataTransfer.files?.[0]);
            }}
          >
            <span className="dropzone-icon" aria-hidden="true">↑</span>
            <span>Drop a .zip here, or click to choose a file</span>
            <input
              ref={fileInputRef}
              type="file"
              accept=".zip,application/zip"
              hidden
              onChange={(e) => {
                pickZip(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </div>
          {zipFile ? (
            <p className="file-chosen">
              <strong>{zipFile.name}</strong> · {formatBytes(zipFile.size)}
            </p>
          ) : null}
          {zipError ? (
            <p className="field-error" role="alert">
              {zipError}
            </p>
          ) : null}
          <button
            type="button"
            className="btn btn-primary btn-block"
            disabled={!zipFile || submitting}
            onClick={() => {
              if (zipFile) onZip(zipFile);
            }}
          >
            {submitting ? (
              <>
                <span className="spinner" aria-hidden="true" /> Starting scan…
              </>
            ) : (
              'Scan this ZIP'
            )}
          </button>
        </section>
      </div>

      <section className="card samples-card" aria-labelledby="samples-heading">
        <h2 id="samples-heading">No project handy? Try a sample</h2>
        <p className="card-hint">
          These small projects ship with CodeScope and already contain findings to explore.
        </p>
        <div className="samples-row">
          {SAMPLES.map((s) => (
            <button
              key={s.id}
              type="button"
              className="btn sample-btn"
              disabled={submitting}
              onClick={() => onSample(s.id)}
              title={s.hint}
            >
              {submittingSample === s.id ? (
                <>
                  <span className="spinner" aria-hidden="true" /> Starting…
                </>
              ) : (
                s.label
              )}
            </button>
          ))}
        </div>
      </section>

      <section className="next-steps" aria-label="What happens next">
        <h2>What happens next</h2>
        <ol>
          <li>
            <strong>Scan runs.</strong> CodeScope reads your files and runs its checks —
            usually under a minute for a small project.
          </li>
          <li>
            <strong>Review findings.</strong> Each finding shows the file, line, severity,
            and a suggested fix. Filter by severity, tool, or rule.
          </li>
          <li>
            <strong>Apply safe fixes.</strong> One click applies a fix CodeScope has marked
            safe. Re-scan to confirm the finding is gone.
          </li>
        </ol>
        <p className="next-note">
          Uploads and repositories are scanned on this machine only. Nothing is executed,
          and nothing is sent anywhere else.
        </p>
      </section>
    </div>
  );
}
