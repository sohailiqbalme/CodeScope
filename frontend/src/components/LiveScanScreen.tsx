/** Maps live.ts state to the Three.js scene, stage details, file history and filterable event feed. Reports navigation choices to App. */
import { useEffect, useMemo, useRef, useState } from 'react';
import { formatBytes, formatDuration } from '../api';
import type { Job, JobTool, LiveFile, ProgressStage, ScanEvent } from '../api';
import { useLiveScan } from '../live';
import LiveScene, { STATIONS } from './three/LiveScene';
import type { CameraPreset } from './three/LiveScene';

export interface LiveScanScreenProps {
  job: Job;
  cancelling: boolean;
  onCancel: () => void;
  onNewScan: () => void;
  onShowResults: () => void;
  /** Open the AST explorer for a file (wired by App when available). */
  onShowAst?: (filePath: string) => void;
  /** Open the findings view filtered to a file (wired by App when available). */
  onShowFindings?: (filePath: string) => void;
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

const STAGE_STATUS_LABELS: Record<string, string> = {
  waiting: 'Waiting',
  running: 'Running',
  completed: 'Done',
  failed: 'Failed',
};

const SCAN_STATUS_LABELS: Record<string, string> = {
  queued: 'Queued',
  running: 'Running',
  done: 'Done',
  failed: 'Failed',
  cancelled: 'Cancelled',
  cancelling: 'Cancelling',
};

const SECURITY_TOOLS = ['semgrep', 'trivy', 'gitleaks', 'osv'];
const QUALITY_TOOLS = ['ruff', 'biome', 'lizard', 'jscpd'];

/** Cache state in plain words (the server's values are not user words). */
const CACHE_WORDS: Record<string, string> = {
  freshly_analyzed: 'Analysed fresh in this scan',
  reused_from_cache: 'Reused from cache — not re-analysed',
  partially_revalidated: 'Partly re-checked, partly reused from cache',
  skipped: 'Skipped',
  failed: 'Failed',
};

const PER_FILE_STAGE_LABELS: Record<string, string> = {
  discovery: 'Discovery',
  lexical: 'Lexical analysis',
  ast: 'Syntax & AST',
  semantic: 'Semantic analysis',
};

const CAMERA_PRESET_BUTTONS: Array<{ key: CameraPreset; label: string }> = [
  { key: 'full', label: 'Full' },
  { key: 'discovery', label: 'Discovery' },
  { key: 'compiler', label: 'Compiler' },
  { key: 'semantic', label: 'Semantic' },
  { key: 'security', label: 'Security' },
  { key: 'results', label: 'Results' },
];

type FeedFilter = 'all' | 'discovery' | 'compiler' | 'security' | 'quality' | 'findings' | 'errors';

const FEED_FILTERS: Array<{ key: FeedFilter; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'discovery', label: 'File Discovery' },
  { key: 'compiler', label: 'Compiler Analysis' },
  { key: 'security', label: 'Security Tools' },
  { key: 'quality', label: 'Quality Tools' },
  { key: 'findings', label: 'Findings' },
  { key: 'errors', label: 'Errors' },
];

type FeedCategory = Exclude<FeedFilter, 'all'> | 'other';

const FEED_CATEGORY_LABELS: Record<FeedCategory, string> = {
  discovery: 'Discovery',
  compiler: 'Compiler',
  security: 'Security',
  quality: 'Quality',
  findings: 'Findings',
  errors: 'Error',
  other: 'Scan',
};

/** Which activity-feed bucket an event belongs to. Failures always land
 *  in Errors, whatever else they are; unmapped events (scan start/finish,
 *  verification, fixes) only show under All. */
/**
 * Bucket events for feed filtering, giving failures priority over the originating stage.
 */
function eventCategory(ev: ScanEvent): FeedCategory {
  const type = ev.event_type;
  if (type === 'scan_failed' || type.endsWith('_failed')) return 'errors';
  const metaTool = typeof ev.metadata?.tool === 'string' ? ev.metadata.tool : null;
  if (type.startsWith('tool_')) {
    if (metaTool && SECURITY_TOOLS.includes(metaTool)) return 'security';
    if (metaTool && QUALITY_TOOLS.includes(metaTool)) return 'quality';
    return 'other';
  }
  if (
    type === 'finding_detected' ||
    type === 'finding_normalized' ||
    type === 'duplicate_finding_removed'
  ) {
    return 'findings';
  }
  if (type === 'file_discovered' || type === 'file_queued') return 'discovery';
  if (type.startsWith('stage_')) {
    if (ev.stage === 'discovery') return 'discovery';
    if (ev.stage === 'lexical' || ev.stage === 'ast' || ev.stage === 'semantic') return 'compiler';
    if (ev.stage === 'security') return 'security';
    if (ev.stage === 'quality') return 'quality';
    if (ev.stage === 'normalization') return 'findings';
    return 'other';
  }
  return 'other';
}

/**
 * Use a display label while preserving unknown tool keys for diagnosis.
 */
function toolDisplayName(tool: string): string {
  return TOOL_DISPLAY_NAMES[tool] ?? tool;
}

/**
 * Format a valid server timestamp locally and leave missing times visibly unavailable.
 */
function fmtTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleTimeString();
}

/**
 * Extract the final component of the API’s slash-separated project path.
 */
function fileBasename(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? filePath : filePath.slice(idx + 1);
}

/**
 * Group by the first project directory and keep root files in a distinct cluster.
 */
function topFolder(filePath: string): string {
  const idx = filePath.indexOf('/');
  return idx === -1 ? '(project root)' : filePath.slice(0, idx);
}

/**
 * Prefer active work and failures over completed stages in the selected file’s history.
 */
function fileCurrentStage(file: LiveFile): string {
  const ss = file.stage_status ?? {};
  for (const key of ['semantic', 'ast', 'lexical', 'discovery']) {
    if (ss[key] === 'running') return `${PER_FILE_STAGE_LABELS[key] ?? key} (running)`;
  }
  for (const key of ['semantic', 'ast', 'lexical', 'discovery']) {
    if (ss[key] === 'failed') return `${PER_FILE_STAGE_LABELS[key] ?? key} (failed)`;
  }
  for (const key of ['semantic', 'ast', 'lexical', 'discovery']) {
    if (ss[key] === 'completed') return PER_FILE_STAGE_LABELS[key] ?? key;
  }
  if (file.status === 'queued') return 'Queued';
  if (file.status === 'discovered') return 'Discovered';
  if (file.status === 'completed') return 'Done';
  if (file.status === 'failed') return 'Failed';
  return file.status;
}

/**
 * Check both the overall state and individual stages so partial parse failures stay visible.
 */
function fileIsFailed(file: LiveFile): boolean {
  return (
    file.status === 'failed' ||
    Object.values(file.stage_status ?? {}).some((s) => s === 'failed')
  );
}

/** Tools-station status, derived the same way the 3D scene derives it. */
/**
 * Combine quality and security stage states with individual tool failures.
 */
function toolsStationStatus(stages: ProgressStage[], tools: JobTool[]): string {
  const sec = stages.find((s) => s.key === 'security');
  const qual = stages.find((s) => s.key === 'quality');
  if (
    sec?.status === 'failed' ||
    qual?.status === 'failed' ||
    tools.some((t) => t.status === 'error' || t.status === 'timeout')
  ) {
    return 'failed';
  }
  if (sec?.status === 'completed' && qual?.status === 'completed') return 'completed';
  if (
    sec?.status === 'running' ||
    qual?.status === 'running' ||
    tools.some((t) => t.status === 'running')
  ) {
    return 'running';
  }
  return 'waiting';
}

/**
 * Maps live.ts state to the Three.js scene, stage details, file history and filterable event
 * feed. Reports navigation choices to App.
 */
export default function LiveScanScreen({
  job,
  cancelling,
  onCancel,
  onNewScan,
  onShowResults,
  onShowAst,
  onShowFindings,
}: LiveScanScreenProps) {
  const live = useLiveScan(job.job_id);

  const [selectedStation, setSelectedStation] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [selectedCluster, setSelectedCluster] = useState<string | null>(null);
  const [cameraPreset, setCameraPreset] = useState<CameraPreset>('full');
  const [showParticles, setShowParticles] = useState(true);
  const [showPaths, setShowPaths] = useState(true);
  const [showLabels, setShowLabels] = useState(true);
  const [showCompleted, setShowCompleted] = useState(true);
  const [showFailed, setShowFailed] = useState(true);
  const [lowPower, setLowPower] = useState(false);
  const [feedFilter, setFeedFilter] = useState<FeedFilter>('all');
  const [historyOpen, setHistoryOpen] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const sceneWrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    /**
     * Keep React state in sync when the user exits fullscreen with the keyboard.
     */
    const onFs = (): void => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFs);
    return () => document.removeEventListener('fullscreenchange', onFs);
  }, []);

  // Severities arrive capitalised from the server — normalise to
  // lowercase for display (same rule as api.ts).
  const bySeverity = useMemo(() => {
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(live.counts?.by_severity ?? {})) {
      out[k.toLowerCase()] = v;
    }
    return out;
  }, [live.counts]);

  if (!live.loaded) {
    return (
      <section className="card live-loading" aria-live="polite">
        <p>Loading scan state…</p>
      </section>
    );
  }

  const running = live.status === 'running' || live.status === 'queued';
  const done = live.status === 'done';
  const progress = live.progress;
  const stages = progress?.stages ?? [];

  const totalFiles = live.counts?.files_total ?? live.files.length;
  const processed =
    live.counts?.files_completed ??
    live.files.filter((f) => f.status === 'completed').length;
  const remaining = Math.max(0, totalFiles - processed);
  const errorFiles = live.files.filter(fileIsFailed).length;

  const selectedStationInfo = STATIONS.find((s) => s.key === selectedStation) ?? null;
  const selectedFileObj = live.files.find((f) => f.file_path === selectedFile) ?? null;
  const clusterFiles = selectedCluster
    ? live.files.filter((f) => topFolder(f.file_path) === selectedCluster)
    : [];

  const feed = live.feed
    .filter((ev) => feedFilter === 'all' || eventCategory(ev) === feedFilter)
    .slice(0, 20);

  /**
   * Focus the station panel and clear any conflicting cluster selection.
   */
  function handleSelectStation(key: string | null): void {
    setSelectedStation(key);
    if (key) setSelectedCluster(null);
  }

  /**
   * Focus the file and reset the previous file’s expanded history.
   */
  function handleSelectFile(filePath: string | null): void {
    setSelectedFile(filePath);
    if (filePath) {
      setSelectedCluster(null);
      setHistoryOpen(false);
    }
  }

  /**
   * Show the folder’s file list in place of an individual station or particle.
   */
  function handleSelectCluster(folder: string): void {
    setSelectedCluster(folder);
    setSelectedStation(null);
    setSelectedFile(null);
  }

  /**
   * Coordinate the scene container with browser fullscreen state and handle unsupported
   * requests.
   */
  function toggleFullscreen(): void {
    const el = sceneWrapRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen();
    } else {
      void el.requestFullscreen();
    }
  }

  return (
    <section className="live-screen" aria-live="polite">
      {live.verificationPass ? (
        <div className="live-banner live-banner-verification" role="status">
          Verification rescan running — second pass
        </div>
      ) : null}
      {!live.connected ? (
        <div className="live-banner live-banner-offline" role="alert">
          Connection to the server lost — showing the last known state.
        </div>
      ) : null}

      {/* ---- Header ---- */}
      <div className="card live-header-card">
        <div className="live-header-top">
          <div className="live-header-titles">
            <h2>Live scan</h2>
            <p className="scan-source">
              <strong>Source:</strong> {live.source || job.source}
            </p>
            <p className="scan-source">
              <strong>Scan ID:</strong> <code>{job.job_id}</code>
              {live.mode ? (
                <>
                  {' · '}
                  <strong>Mode:</strong> {live.mode}
                </>
              ) : null}
            </p>
          </div>
          <span className={`live-status-badge live-status-${live.status}`}>
            {SCAN_STATUS_LABELS[live.status] ?? live.status}
          </span>
        </div>

        <dl className="progress-stats">
          <div>
            <dt>Started</dt>
            <dd className="live-stat-small">
              {live.startedAt ? new Date(live.startedAt).toLocaleString() : '—'}
            </dd>
          </div>
          <div>
            <dt>Elapsed</dt>
            <dd>
              {live.elapsedSeconds != null ? formatDuration(live.elapsedSeconds) : '—'}
            </dd>
          </div>
          {progress?.eta_seconds != null ? (
            <div>
              <dt>Estimated time left</dt>
              <dd>{formatDuration(progress.eta_seconds)}</dd>
            </div>
          ) : null}
        </dl>

        {progress ? (
          progress.indeterminate ? (
            <p className="live-indeterminate">
              <span className="spinner" aria-hidden="true" /> Working — this stage has no fixed
              measure.
            </p>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <div
                className="progress-bar"
                role="progressbar"
                aria-valuenow={Math.round(progress.overall_percent)}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-label="Scan progress"
                style={{ flex: 1, margin: 0 }}
              >
                <div className="progress-fill" style={{ width: `${progress.overall_percent}%` }} />
              </div>
              <span className="live-progress-pct">
                {Math.round(progress.overall_percent)}%
              </span>
            </div>
          )
        ) : (
          <p className="live-indeterminate">
            <span className="spinner" aria-hidden="true" /> Starting…
          </p>
        )}

        {live.error ? (
          <p className="live-error">
            <strong>Scan error:</strong> {live.error.error}
            {live.error.detail ? ` — ${live.error.detail}` : ''}
          </p>
        ) : null}

        {live.warnings.length > 0 ? (
          <div className="warnings-box">
            <strong>Warnings</strong>
            <ul>
              {live.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          </div>
        ) : null}

        <div className="live-header-actions">
          {running ? (
            <button type="button" className="btn btn-danger" disabled={cancelling} onClick={onCancel}>
              {cancelling ? (
                <>
                  <span className="spinner" aria-hidden="true" /> Cancelling…
                </>
              ) : (
                'Cancel scan'
              )}
            </button>
          ) : null}
          {done ? (
            <button type="button" className="btn btn-primary" onClick={onShowResults}>
              View results
            </button>
          ) : null}
          {done || live.status === 'failed' || live.status === 'cancelled' ? (
            <button type="button" className="btn" onClick={onNewScan}>
              New scan
            </button>
          ) : null}
        </div>
      </div>

      {/* ---- Stat cards ---- */}
      <div className="live-stat-grid">
        <div className="live-stat">
          <span className="live-stat-number">{totalFiles}</span>
          <span className="live-stat-label">Total files</span>
        </div>
        <div className="live-stat">
          <span className="live-stat-number">{processed}</span>
          <span className="live-stat-label">Processed</span>
        </div>
        <div className="live-stat">
          <span className="live-stat-number">{remaining}</span>
          <span className="live-stat-label">Remaining</span>
        </div>
        <div className="live-stat">
          <span className="live-stat-number">{errorFiles}</span>
          <span className="live-stat-label">With errors</span>
        </div>
        <div className="live-stat">
          <span className="live-stat-number">{live.counts?.total_findings ?? 0}</span>
          <span className="live-stat-label">Findings</span>
        </div>
        <div className="live-stat">
          <span className="live-stat-number">{live.counts?.files_with_findings ?? 0}</span>
          <span className="live-stat-label">Files with findings</span>
        </div>
      </div>
      <div className="live-severity-row" aria-label="Findings by severity">
        {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
          <span key={sev} className={`severity-badge severity-${sev}`}>
            {sev[0].toUpperCase() + sev.slice(1)}: {bySeverity[sev] ?? 0}
          </span>
        ))}
      </div>

      {/* ---- 3D scene ---- */}
      <div className="card live-scene-card">
        <div className="live-toolbar" role="toolbar" aria-label="3D view controls">
          <div className="live-presets" role="group" aria-label="Camera view">
            {CAMERA_PRESET_BUTTONS.map((p) => (
              <button
                key={p.key}
                type="button"
                className={`chip live-preset-chip${cameraPreset === p.key ? ' chip-active' : ''}`}
                aria-pressed={cameraPreset === p.key}
                onClick={() => setCameraPreset(p.key)}
              >
                {p.label}
              </button>
            ))}
          </div>
          <div className="live-toggles" role="group" aria-label="Scene toggles">
            <button
              type="button"
              className={`btn btn-small live-toggle${showParticles ? ' live-toggle-on' : ''}`}
              aria-pressed={showParticles}
              onClick={() => setShowParticles((v) => !v)}
            >
              Particles
            </button>
            <button
              type="button"
              className={`btn btn-small live-toggle${showPaths ? ' live-toggle-on' : ''}`}
              aria-pressed={showPaths}
              onClick={() => setShowPaths((v) => !v)}
            >
              Paths
            </button>
            <button
              type="button"
              className={`btn btn-small live-toggle${showLabels ? ' live-toggle-on' : ''}`}
              aria-pressed={showLabels}
              onClick={() => setShowLabels((v) => !v)}
            >
              Labels
            </button>
            <button
              type="button"
              className={`btn btn-small live-toggle${showCompleted ? ' live-toggle-on' : ''}`}
              aria-pressed={showCompleted}
              onClick={() => setShowCompleted((v) => !v)}
            >
              Completed
            </button>
            <button
              type="button"
              className={`btn btn-small live-toggle${showFailed ? ' live-toggle-on' : ''}`}
              aria-pressed={showFailed}
              onClick={() => setShowFailed((v) => !v)}
            >
              Failed
            </button>
            <button
              type="button"
              className={`btn btn-small live-toggle${lowPower ? ' live-toggle-on' : ''}`}
              aria-pressed={lowPower}
              onClick={() => setLowPower((v) => !v)}
            >
              Low power
            </button>
            <button type="button" className="btn btn-small" onClick={toggleFullscreen}>
              {isFullscreen ? 'Exit full screen' : 'Full screen'}
            </button>
          </div>
        </div>
        <div ref={sceneWrapRef} className="live-scene-wrap">
          <LiveScene
            files={live.files}
            stages={stages}
            tools={live.tools}
            counts={live.counts}
            verificationPass={live.verificationPass}
            selectedStation={selectedStation}
            selectedFile={selectedFile}
            onSelectStation={handleSelectStation}
            onSelectFile={handleSelectFile}
            onSelectCluster={handleSelectCluster}
            showParticles={showParticles}
            showPaths={showPaths}
            showLabels={showLabels}
            showCompleted={showCompleted}
            showFailed={showFailed}
            lowPower={lowPower}
            cameraPreset={cameraPreset}
          />
          <div className="live-scene-hint">
            Drag to orbit · Scroll to zoom · Click a station or a file particle
          </div>
        </div>
      </div>

      {/* ---- Detail panels + activity feed ---- */}
      <div className="live-panels">
        <div className="live-panels-left">
          {selectedStationInfo ? (
            <StationPanel
              stationKey={selectedStationInfo.key}
              label={selectedStationInfo.label}
              description={selectedStationInfo.description}
              color={selectedStationInfo.color}
              stages={stages}
              tools={live.tools}
              totalFindings={live.counts?.total_findings ?? 0}
              duplicatesRemoved={live.duplicatesRemoved}
              onClose={() => setSelectedStation(null)}
            />
          ) : null}

          {selectedFileObj ? (
            <FilePanel
              file={selectedFileObj}
              history={live.feed.filter((ev) => ev.file_path === selectedFileObj.file_path)}
              historyOpen={historyOpen}
              onToggleHistory={() => setHistoryOpen((v) => !v)}
              onShowAst={onShowAst}
              onShowFindings={onShowFindings}
              onClose={() => setSelectedFile(null)}
            />
          ) : null}

          {selectedCluster ? (
            <div className="card live-detail-panel">
              <div className="live-detail-head">
                <h3>Folder: {selectedCluster}</h3>
                <button
                  type="button"
                  className="btn btn-small btn-ghost"
                  onClick={() => setSelectedCluster(null)}
                >
                  Close
                </button>
              </div>
              <p className="muted">
                {clusterFiles.length} {clusterFiles.length === 1 ? 'file' : 'files'} in this
                folder. Pick one to inspect it.
              </p>
              <ol className="live-cluster-list">
                {clusterFiles.slice(0, 50).map((f) => (
                  <li key={f.file_path}>
                    <button
                      type="button"
                      className="link-button file-cell"
                      onClick={() => handleSelectFile(f.file_path)}
                    >
                      {f.file_path}
                    </button>
                  </li>
                ))}
              </ol>
              {clusterFiles.length > 50 ? (
                <p className="muted">Showing 50 of {clusterFiles.length} files.</p>
              ) : null}
            </div>
          ) : null}

          {!selectedStationInfo && !selectedFileObj && !selectedCluster ? (
            <p className="muted live-panels-empty">
              Click a station or a file particle in the 3D view to inspect it here.
            </p>
          ) : null}
        </div>

        <div className="card live-feed-card">
          <h3>Activity</h3>
          <div className="live-feed-filters" role="group" aria-label="Filter activity">
            {FEED_FILTERS.map((f) => (
              <button
                key={f.key}
                type="button"
                className={`chip${feedFilter === f.key ? ' chip-active' : ''}`}
                aria-pressed={feedFilter === f.key}
                onClick={() => setFeedFilter(f.key)}
              >
                {f.label}
              </button>
            ))}
          </div>
          {feed.length === 0 ? (
            <p className="muted">No events in this category yet.</p>
          ) : (
            <ol className="live-feed">
              {feed.map((ev) => {
                const category = eventCategory(ev);
                const metaTool =
                  typeof ev.metadata?.tool === 'string' ? ev.metadata.tool : null;
                const hasMetadata = Object.keys(ev.metadata ?? {}).length > 0;
                return (
                  <li key={ev.event_id} className="live-feed-item">
                    <div className="live-feed-head">
                      <span className={`feed-cat feed-cat-${category}`}>
                        {FEED_CATEGORY_LABELS[category]}
                      </span>
                      <span className="live-feed-type">{ev.event_type}</span>
                      <span className="live-feed-time">{fmtTime(ev.timestamp)}</span>
                    </div>
                    {ev.file_path ? (
                      <div className="file-cell live-feed-file">{ev.file_path}</div>
                    ) : null}
                    {metaTool ? (
                      <div className="live-feed-tool">Tool: {toolDisplayName(metaTool)}</div>
                    ) : null}
                    {ev.status ? (
                      <div className="live-feed-status">Status: {ev.status}</div>
                    ) : null}
                    {hasMetadata ? (
                      <details className="live-feed-meta">
                        <summary>Details</summary>
                        <pre>{JSON.stringify(ev.metadata, null, 2)}</pre>
                      </details>
                    ) : null}
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Station detail panel                                                */
/* ------------------------------------------------------------------ */

interface StationPanelProps {
  stationKey: string;
  label: string;
  description: string;
  color: string;
  stages: ProgressStage[];
  tools: JobTool[];
  totalFindings: number;
  duplicatesRemoved: number;
  onClose: () => void;
}

/**
 * Render measured stage progress without implying a known denominator when counts are
 * absent.
 */
function StageFraction({ stage }: { stage: ProgressStage }) {
  return (
    <dl className="live-stage-stats">
      <div>
        <dt>Status</dt>
        <dd>{STAGE_STATUS_LABELS[stage.status] ?? stage.status}</dd>
      </div>
      {stage.fraction != null ? (
        <div>
          <dt>Progress</dt>
          <dd>{Math.round(stage.fraction * 100)}%</dd>
        </div>
      ) : null}
      {stage.duration_seconds != null ? (
        <div>
          <dt>Duration</dt>
          <dd>{formatDuration(stage.duration_seconds)}</dd>
        </div>
      ) : null}
      <div>
        <dt>Files</dt>
        <dd>
          {stage.files_done}
          {stage.files_total > 0 ? ` / ${stage.files_total}` : ''}
        </dd>
      </div>
    </dl>
  );
}

/**
 * List tool statuses and timings from the active job, including skipped checks.
 */
function ToolRows({ tools, title }: { tools: JobTool[]; title: string }) {
  if (tools.length === 0) return null;
  return (
    <div className="live-tool-group">
      <h4>{title}</h4>
      <ol className="tool-list">
        {tools.map((tool) => (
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
  );
}

/**
 * Display the selected station’s actual stage counts, timing and tool evidence.
 */
function StationPanel({
  stationKey,
  label,
  description,
  color,
  stages,
  tools,
  totalFindings,
  duplicatesRemoved,
  onClose,
}: StationPanelProps) {
  const stage = stages.find((s) => s.key === stationKey);
  const lexicalNote =
    stationKey === 'lexical' && stage && typeof stage.detail?.note === 'string'
      ? (stage.detail.note as string)
      : null;

  return (
    <div className="card live-detail-panel">
      <div className="live-detail-head">
        <h3>
          <span
            className="live-station-dot"
            style={{ backgroundColor: color }}
            aria-hidden="true"
          />
          {label}
        </h3>
        <button type="button" className="btn btn-small btn-ghost" onClick={onClose}>
          Close
        </button>
      </div>
      <p className="muted">{description}</p>

      {stationKey === 'tools' ? (
        <>
          <p>
            <strong>Status:</strong>{' '}
            {STAGE_STATUS_LABELS[toolsStationStatus(stages, tools)] ?? 'Waiting'}
          </p>
          <ToolRows
            title="Security"
            tools={tools.filter((t) => SECURITY_TOOLS.includes(t.tool))}
          />
          <ToolRows
            title="Quality"
            tools={tools.filter((t) => QUALITY_TOOLS.includes(t.tool))}
          />
          <ToolRows
            title="Other tools"
            tools={tools.filter(
              (t) => !SECURITY_TOOLS.includes(t.tool) && !QUALITY_TOOLS.includes(t.tool),
            )}
          />
        </>
      ) : stage ? (
        <>
          <StageFraction stage={stage} />
          {stage.fraction != null ? (
            <div className="progress-bar live-stage-bar" aria-hidden="true">
              <div className="progress-fill" style={{ width: `${stage.fraction * 100}%` }} />
            </div>
          ) : null}
          {lexicalNote ? <p className="live-stage-note">{lexicalNote}</p> : null}
        </>
      ) : (
        <p className="muted">No progress reported for this stage yet.</p>
      )}

      {stationKey === 'normalization' ? (
        <dl className="live-stage-stats">
          <div>
            <dt>Findings detected</dt>
            <dd>{totalFindings + duplicatesRemoved}</dd>
          </div>
          <div>
            <dt>Unique findings</dt>
            <dd>{totalFindings}</dd>
          </div>
          <div>
            <dt>Duplicates removed</dt>
            <dd>{duplicatesRemoved}</dd>
          </div>
        </dl>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* File detail panel                                                   */
/* ------------------------------------------------------------------ */

interface FilePanelProps {
  file: LiveFile;
  history: ScanEvent[];
  historyOpen: boolean;
  onToggleHistory: () => void;
  onShowAst?: (filePath: string) => void;
  onShowFindings?: (filePath: string) => void;
  onClose: () => void;
}

/**
 * Display one file’s processing history and route detail requests to the corresponding
 * inspector.
 */
function FilePanel({
  file,
  history,
  historyOpen,
  onToggleHistory,
  onShowAst,
  onShowFindings,
  onClose,
}: FilePanelProps) {
  const cacheWords = file.cache_state ? (CACHE_WORDS[file.cache_state] ?? file.cache_state) : '—';
  const failed = fileIsFailed(file);
  return (
    <div className="card live-detail-panel">
      <div className="live-detail-head">
        <h3>{fileBasename(file.file_path)}</h3>
        <button type="button" className="btn btn-small btn-ghost" onClick={onClose}>
          Close
        </button>
      </div>
      <p className="file-cell live-file-path">{file.file_path}</p>
      <dl className="live-stage-stats">
        <div>
          <dt>Language</dt>
          <dd>{file.language ?? '—'}</dd>
        </div>
        <div>
          <dt>Size</dt>
          <dd>{file.size != null ? formatBytes(file.size) : '—'}</dd>
        </div>
        <div>
          <dt>Current stage</dt>
          <dd>{fileCurrentStage(file)}</dd>
        </div>
        <div>
          <dt>Cache</dt>
          <dd>{cacheWords}</dd>
        </div>
        <div>
          <dt>Findings</dt>
          <dd>{file.findings_count}</dd>
        </div>
        {file.duration_seconds != null ? (
          <div>
            <dt>Duration</dt>
            <dd>{formatDuration(file.duration_seconds)}</dd>
          </div>
        ) : null}
      </dl>

      <h4>Per-stage status</h4>
      <ol className="live-file-stages">
        {['discovery', 'lexical', 'ast', 'semantic'].map((key) => {
          const s = file.stage_status?.[key];
          return (
            <li key={key}>
              <span className="live-file-stage-name">{PER_FILE_STAGE_LABELS[key]}</span>
              <span>{s ? (STAGE_STATUS_LABELS[s] ?? s) : 'Waiting'}</span>
            </li>
          );
        })}
      </ol>

      {failed && file.error ? (
        <p className="live-error">
          <strong>Error:</strong> {file.error}
        </p>
      ) : null}

      <div className="live-file-actions">
        {onShowAst ? (
          <button
            type="button"
            className="btn btn-small"
            onClick={() => onShowAst(file.file_path)}
          >
            View AST
          </button>
        ) : null}
        {onShowFindings ? (
          <button
            type="button"
            className="btn btn-small"
            onClick={() => onShowFindings(file.file_path)}
          >
            Related findings
          </button>
        ) : null}
        <button
          type="button"
          className="btn btn-small"
          aria-expanded={historyOpen}
          onClick={onToggleHistory}
        >
          {historyOpen ? 'Hide processing history' : 'Processing history'}
        </button>
      </div>

      {historyOpen ? (
        history.length === 0 ? (
          <p className="muted">No recent events recorded for this file.</p>
        ) : (
          <ol className="live-history">
            {history.map((ev) => (
              <li key={ev.event_id}>
                <span className="live-feed-time">{fmtTime(ev.timestamp)}</span>{' '}
                <span>{ev.event_type}</span>
                {ev.status ? <span> — {ev.status}</span> : null}
              </li>
            ))}
          </ol>
        )
      ) : null}
    </div>
  );
}
