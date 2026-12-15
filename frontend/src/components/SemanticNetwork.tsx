/** Requests symbol nodes and edges from the API and projects selected graph relationships and flags into the inspection view. */
import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import type { Finding, SemanticEdge, SemanticNode, SemanticResponse } from '../api';
import ErrorPanel from './ErrorPanel';

interface SemanticNetworkProps {
  jobId: string;
}

const KIND_COLORS: Record<string, string> = {
  module: '#2563eb',
  function: '#059669',
  class: '#7c3aed',
  variable: '#d97706',
  import: '#0891b2',
};

const KIND_LABELS: Record<string, string> = {
  module: 'Module',
  function: 'Function',
  class: 'Class',
  variable: 'Variable',
  import: 'Import',
};

const MAX_NODES = 500;
const COL_WIDTH = 230;
const ROW_HEIGHT = 92;
const NODE_R = 16;

/** Pull every string value out of a flag record, for name matching. */
/**
 * Collect the rule markers attached to a symbol for labels and filtering.
 */
function flagStrings(rec: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const v of Object.values(rec)) {
    if (typeof v === 'string') out.push(v);
    else if (Array.isArray(v)) {
      for (const item of v) if (typeof item === 'string') out.push(item);
    }
  }
  return out;
}

/**
 * Build a membership index so repeated graph checks can look up flags directly.
 */
function flagNameSet(records: Array<Record<string, unknown>> | undefined): Set<string> {
  const set = new Set<string>();
  for (const rec of records ?? []) {
    for (const s of flagStrings(rec)) set.add(s);
  }
  return set;
}

interface PlacedNode extends SemanticNode {
  x: number;
  y: number;
}

/**
 * Compute display positions from graph records without changing server-side symbol
 * identities.
 */
function layout(nodes: SemanticNode[]): PlacedNode[] {
  const byFile = new Map<string, SemanticNode[]>();
  for (const n of nodes) {
    const list = byFile.get(n.file) ?? [];
    list.push(n);
    byFile.set(n.file, list);
  }
  const placed: PlacedNode[] = [];
  let col = 0;
  for (const [, list] of [...byFile.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    list.forEach((n, i) => {
      placed.push({
        ...n,
        x: col * COL_WIDTH + COL_WIDTH / 2,
        y: i * ROW_HEIGHT + ROW_HEIGHT / 2,
      });
    });
    col += 1;
  }
  return placed;
}

/**
 * Render a distinct symbol shape for each node kind using the computed coordinates.
 */
function nodeShape(node: PlacedNode, color: string, ring: string | null, muted: boolean) {
  const opacity = muted ? 0.35 : 1;
  const ringProps = ring
    ? { stroke: ring, strokeWidth: 3, fill: 'none' as const }
    : { stroke: 'none' as const, strokeWidth: 0, fill: 'none' as const };
  switch (node.kind) {
    case 'module':
      return (
        <g opacity={opacity}>
          <rect x={node.x - 16} y={node.y - 16} width={32} height={32} fill={color} />
          {ring ? (
            <rect x={node.x - 22} y={node.y - 22} width={44} height={44} {...ringProps} />
          ) : null}
        </g>
      );
    case 'class':
      return (
        <g opacity={opacity}>
          <polygon
            points={`${node.x},${node.y - 20} ${node.x + 20},${node.y} ${node.x},${node.y + 20} ${node.x - 20},${node.y}`}
            fill={color}
          />
          {ring ? (
            <polygon
              points={`${node.x},${node.y - 27} ${node.x + 27},${node.y} ${node.x},${node.y + 27} ${node.x - 27},${node.y}`}
              {...ringProps}
            />
          ) : null}
        </g>
      );
    case 'import':
      return (
        <g opacity={opacity}>
          <polygon
            points={`${node.x},${node.y - 18} ${node.x + 18},${node.y + 14} ${node.x - 18},${node.y + 14}`}
            fill={color}
          />
          {ring ? (
            <polygon
              points={`${node.x},${node.y - 25} ${node.x + 25},${node.y + 19} ${node.x - 25},${node.y + 19}`}
              {...ringProps}
            />
          ) : null}
        </g>
      );
    case 'variable':
      return (
        <g opacity={opacity}>
          <circle cx={node.x} cy={node.y} r={9} fill={color} />
          {ring ? <circle cx={node.x} cy={node.y} r={15} {...ringProps} /> : null}
        </g>
      );
    case 'function':
    default:
      return (
        <g opacity={opacity}>
          <circle cx={node.x} cy={node.y} r={NODE_R} fill={color} />
          {ring ? <circle cx={node.x} cy={node.y} r={NODE_R + 7} {...ringProps} /> : null}
        </g>
      );
  }
}

/**
 * Requests symbol nodes and edges from the API and projects selected graph relationships and
 * flags into the inspection view.
 */
export default function SemanticNetwork({ jobId }: SemanticNetworkProps) {
  const [data, setData] = useState<SemanticResponse | null>(null);
  const [fileFilter, setFileFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [related, setRelated] = useState<Finding[] | null>(null);
  const [relatedLoading, setRelatedLoading] = useState(false);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    setSelectedId(null);
    setRelated(null);
    api
      .getSemantic(jobId, fileFilter || undefined)
      .then((res) => {
        if (alive) setData(res);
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
  }, [jobId, fileFilter, reloadTick]);

  const files = useMemo(() => data?.files ?? [], [data]);

  const flags = data?.flags ?? {};
  const undefinedNames = useMemo(() => flagNameSet(flags.undefined_symbols), [flags]);
  const duplicateNames = useMemo(() => flagNameSet(flags.duplicates), [flags]);
  const wrongArgNames = useMemo(() => flagNameSet(flags.wrong_arg_counts), [flags]);
  const unusedNames = useMemo(
    () =>
      new Set([
        ...flagNameSet(flags.unused_functions),
        ...flagNameSet(flags.unused_imports),
      ]),
    [flags],
  );
  const circularNames = useMemo(() => flagNameSet(flags.circular_imports), [flags]);

  const nodes = useMemo(() => data?.nodes ?? [], [data]);
  const shownNodes = useMemo(() => nodes.slice(0, MAX_NODES), [nodes]);
  const placed = useMemo(() => layout(shownNodes), [shownNodes]);
  const byId = useMemo(() => new Map(placed.map((n) => [n.id, n])), [placed]);

  const edges = useMemo(() => data?.edges ?? [], [data]);
  const svgWidth = useMemo(() => {
    const cols = new Set(placed.map((n) => n.file)).size;
    return Math.max(320, cols * COL_WIDTH + 40);
  }, [placed]);
  const svgHeight = useMemo(() => {
    const rows = Math.max(1, ...Object.values(
      placed.reduce<Record<string, number>>((acc, n) => {
        acc[n.file] = (acc[n.file] ?? 0) + 1;
        return acc;
      }, {}),
    ));
    return Math.max(140, rows * ROW_HEIGHT + 60);
  }, [placed]);

  const selected = selectedId ? byId.get(selectedId) ?? null : null;
  const selectedEdges = useMemo(() => {
    if (!selected) return [] as SemanticEdge[];
    return edges.filter((e) => e.from === selected.id || e.to === selected.id);
  }, [edges, selected]);

  /**
   * Update the detail pane for the chosen record without re-running the scan.
   */
  function handleSelect(node: PlacedNode) {
    setSelectedId(node.id);
    setRelated(null);
    setRelatedLoading(true);
    api
      .queryFindings(jobId, { file: node.file, limit: 50, offset: 0 })
      .then((res) => setRelated(res.findings))
      .catch(() => setRelated([]))
      .finally(() => setRelatedLoading(false));
  }

  /**
   * Use the import-cycle evidence to distinguish circular edges from ordinary relationships.
   */
  function edgeIsCircular(e: SemanticEdge): boolean {
    if (e.kind !== 'imports') return false;
    const fromNode = e.from ? byId.get(e.from) : null;
    const toNode = e.to ? byId.get(e.to) : null;
    const names = new Set<string>();
    if (fromNode) names.add(fromNode.name);
    if (toNode) names.add(toNode.name);
    if (e.to_name) names.add(e.to_name);
    for (const n of names) if (circularNames.has(n)) return true;
    // Circular-import flags may name files instead of symbols.
    if (fromNode && circularNames.has(fromNode.file)) return true;
    if (toNode && circularNames.has(toNode.file)) return true;
    return false;
  }

  if (loading) {
    return (
      <section className="card" aria-label="Semantic network">
        <h2>Semantic network</h2>
        <p className="muted" aria-live="polite">
          <span className="spinner" aria-hidden="true" /> Loading the symbol graph…
        </p>
      </section>
    );
  }

  if (error) {
    return (
      <ErrorPanel
        title="Could not load the semantic graph"
        whatHappened="The symbol graph could not be loaded, so there is nothing to draw."
        why={error.message}
        whatToDo="Try again, or start a new scan."
        error={error}
        retryLabel="Retry"
        onRetry={() => setReloadTick((t) => t + 1)}
      />
    );
  }

  return (
    <section className="card semantic-network" aria-label="Semantic network">
      <h2>Semantic network</h2>
      <p className="muted">
        Symbols and how they connect — calls, imports and references. Click a node for its
        definition and related findings.
      </p>

      <div className="filters-row semantic-controls">
        <label>
          File
          <select
            className="input"
            value={fileFilter}
            onChange={(e) => setFileFilter(e.target.value)}
          >
            <option value="">All files</option>
            {files.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
        </label>
        <div className="graph-legend" aria-label="Legend">
          <span><i className="legend-shape legend-square" /> Module</span>
          <span><i className="legend-shape legend-circle" /> Function</span>
          <span><i className="legend-shape legend-diamond" /> Class</span>
          <span><i className="legend-shape legend-small-circle" /> Variable</span>
          <span><i className="legend-shape legend-triangle" /> Import</span>
          <span><i className="legend-line legend-solid" /> Calls</span>
          <span><i className="legend-line legend-dashed" /> Imports</span>
          <span><i className="legend-line legend-dotted" /> References</span>
        </div>
      </div>

      {data?.truncated ? (
        <p className="coverage-box" role="note">
          Showing a partial graph — too many symbols to draw all.
        </p>
      ) : null}
      {nodes.length > MAX_NODES ? (
        <p className="coverage-box" role="note">
          Showing the first {MAX_NODES} of {nodes.length} symbols — too many to draw all at once.
          Pick a file above to narrow the graph.
        </p>
      ) : null}

      {placed.length === 0 ? (
        <p className="empty-state-inline">No symbols were recorded for this scan.</p>
      ) : (
        <div className="graph-wrap">
          <svg
            className="semantic-svg"
            width={svgWidth}
            height={svgHeight}
            role="img"
            aria-label={`Symbol graph with ${placed.length} nodes`}
          >
            {edges.map((e, i) => {
              const from = e.from ? byId.get(e.from) : null;
              const to = e.to ? byId.get(e.to) : null;
              if (!from || !to) return null;
              const circular = edgeIsCircular(e);
              const stroke = circular ? '#dc2626' : 'var(--text-muted)';
              const dash =
                e.kind === 'imports' ? '6 4' : e.kind === 'references' ? '2 4' : undefined;
              return (
                <line
                  key={i}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke={stroke}
                  strokeWidth={circular ? 2.5 : 1.5}
                  strokeDasharray={dash}
                />
              );
            })}
            {placed.map((n) => {
              const ring = undefinedNames.has(n.name)
                ? '#dc2626'
                : duplicateNames.has(n.name)
                  ? '#ea580c'
                  : null;
              const muted = unusedNames.has(n.name);
              const color = KIND_COLORS[n.kind] ?? '#64748b';
              return (
                <g
                  key={n.id}
                  className="graph-node"
                  role="button"
                  tabIndex={0}
                  aria-label={`${KIND_LABELS[n.kind] ?? n.kind} ${n.name}, ${n.file}:${n.line}`}
                  onClick={() => handleSelect(n)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      handleSelect(n);
                    }
                  }}
                >
                  {nodeShape(n, color, ring, muted)}
                  <text x={n.x} y={n.y + 34} textAnchor="middle" className="graph-node-label">
                    {n.name}
                  </text>
                  {wrongArgNames.has(n.name) ? (
                    <text x={n.x} y={n.y - 26} textAnchor="middle" className="graph-flag-label">
                      wrong argument count
                    </text>
                  ) : null}
                </g>
              );
            })}
          </svg>
        </div>
      )}

      <div className="semantic-flags" aria-label="Flags">
        <h3>Flags</h3>
        {Object.entries(flags).map(([key, list]) => (
          <p key={key}>
            <strong>{key.replace(/_/g, ' ')}:</strong>{' '}
            {list.length === 0 ? 'none' : `${list.length} recorded`}
          </p>
        ))}
        {Object.keys(flags).length === 0 ? (
          <p className="muted">No flags were recorded for this scan.</p>
        ) : null}
      </div>

      {selected ? (
        <aside className="finding-detail-panel semantic-detail" aria-live="polite">
          <h3>Selected symbol</h3>
          <dl className="detail-list">
            <div>
              <dt>Name</dt>
              <dd>{selected.name}</dd>
            </div>
            <div>
              <dt>Kind</dt>
              <dd>{KIND_LABELS[selected.kind] ?? selected.kind}</dd>
            </div>
            <div>
              <dt>Defined at</dt>
              <dd>
                <span className="file-cell">{selected.file}</span>, line {selected.line}
              </dd>
            </div>
            <div>
              <dt>References</dt>
              <dd>
                {selectedEdges.length === 0 ? (
                  'No edges touch this symbol.'
                ) : (
                  <ul>
                    {selectedEdges.map((e, i) => {
                      const otherId = e.from === selected.id ? e.to : e.from;
                      const other = otherId ? byId.get(otherId) : null;
                      return (
                        <li key={i}>
                          {e.kind} — {other ? `${other.name} (${other.file}:${other.line})` : (e.to_name ?? 'unknown')}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </dd>
            </div>
            <div>
              <dt>Related findings</dt>
              <dd>
                {relatedLoading ? (
                  'Loading…'
                ) : related === null ? (
                  '—'
                ) : related.length === 0 ? (
                  'No findings in this file.'
                ) : (
                  <ul>
                    {related.map((f) => (
                      <li key={f.index}>
                        <span className={`severity-badge severity-${f.severity}`}>{f.severity}</span>{' '}
                        {f.file}:{f.line ?? '?'} — {f.message}
                      </li>
                    ))}
                  </ul>
                )}
              </dd>
            </div>
          </dl>
          <button type="button" className="btn btn-small" onClick={() => setSelectedId(null)}>
            Clear selection
          </button>
        </aside>
      ) : null}
    </section>
  );
}
