/** Requests a selected file tree from api.ts. Shows matching nodes, source lines and parse errors for the current scan. */
import { useEffect, useMemo, useState } from 'react';
import { api, ApiError } from '../api';
import type { AstNode, AstResponse, LiveFile } from '../api';
import ErrorPanel from './ErrorPanel';

interface AstExplorerProps {
  jobId: string;
  files: LiveFile[];
  initialFile?: string | null;
  onClose?: () => void;
}

const AST_LANGUAGES = ['.py', '.js', '.jsx', '.ts', '.tsx'];

/**
 * Identify the parser behind the tree so users can interpret its node names.
 */
function parserLabel(language: string | null): string {
  const lang = (language ?? '').toLowerCase();
  if (lang === 'python') return 'Python ast';
  if (lang === 'javascript' || lang === 'typescript') return 'Tree-sitter';
  return 'No parser for this language';
}

/**
 * Choose an inspectable source when navigation did not provide a specific file.
 */
function defaultFile(files: LiveFile[], initialFile?: string | null): string | null {
  if (initialFile && files.some((f) => f.file_path === initialFile)) return initialFile;
  const parsed = files.find((f) =>
    AST_LANGUAGES.some((ext) => f.file_path.toLowerCase().endsWith(ext)),
  );
  return parsed?.file_path ?? files[0]?.file_path ?? null;
}

/**
 * Count nested nodes recursively to label a collapsed subtree.
 */
function countDescendants(node: AstNode): number {
  let n = 1;
  for (const child of node.children ?? []) n += countDescendants(child);
  return n;
}

/** Does this subtree contain a node whose type matches the query? */
/**
 * Keep ancestors of search hits visible so the path to a matching node remains navigable.
 */
function subtreeMatches(node: AstNode, q: string): boolean {
  if (node.type.toLowerCase().includes(q)) return true;
  return (node.children ?? []).some((c) => subtreeMatches(c, q));
}

interface TreeNodeProps {
  node: AstNode;
  path: string[];
  depth: number;
  search: string;
  selectedPath: string | null;
  onSelect: (path: string[], node: AstNode) => void;
}

/**
 * Render one node and its visible children recursively, preserving selection and expansion
 * callbacks.
 */
function TreeNode({ node, path, depth, search, selectedPath, onSelect }: TreeNodeProps) {
  const q = search.trim().toLowerCase();
  const matches = q !== '' && node.type.toLowerCase().includes(q);
  const hasMatchBelow =
    q !== '' && (node.children ?? []).some((c) => subtreeMatches(c, q));
  // When searching, matching subtrees start expanded so matches are visible.
  const [open, setOpen] = useState(depth < 2);
  const expanded = q !== '' ? open || hasMatchBelow || matches : open;
  const children = node.children ?? [];
  const pathKey = path.join(' > ');
  const selected = selectedPath === pathKey;

  return (
    <li className="ast-node">
      <div className={`ast-node-row${selected ? ' ast-node-selected' : ''}`}>
        {children.length > 0 ? (
          <button
            type="button"
            className="ast-toggle"
            aria-expanded={expanded}
            aria-label={expanded ? `Collapse ${node.type}` : `Expand ${node.type}`}
            onClick={() => setOpen((v) => !v)}
          >
            {expanded ? '−' : '+'}
          </button>
        ) : (
          <span className="ast-toggle ast-toggle-leaf" aria-hidden="true" />
        )}
        <button
          type="button"
          className={`ast-node-label${matches ? ' ast-match' : ''}`}
          onClick={() => onSelect(path, node)}
        >
          <span className="ast-node-type">{node.type}</span>
          <span className="ast-node-loc">
            line {node.line ?? '—'}
            {node.col != null ? `, col ${node.col}` : ''}
            {node.end_line != null ? ` – ${node.end_line}` : ''}
          </span>
        </button>
      </div>
      {expanded && children.length > 0 ? (
        <ul className="ast-children">
          {children.map((child, i) => (
            <TreeNode
              key={`${child.type}-${child.line ?? '?'}${child.col ?? ''}-${i}`}
              node={child}
              path={[...path, child.type]}
              depth={depth + 1}
              search={search}
              selectedPath={selectedPath}
              onSelect={onSelect}
            />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

/**
 * Requests a selected file tree from api.ts. Shows matching nodes, source lines and parse
 * errors for the current scan.
 */
export default function AstExplorer({ jobId, files, initialFile, onClose }: AstExplorerProps) {
  const [selectedFile, setSelectedFile] = useState<string | null>(() =>
    defaultFile(files, initialFile),
  );
  const [ast, setAst] = useState<AstResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [noAst, setNoAst] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [search, setSearch] = useState('');
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<AstNode | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  // Keep the picker in sync if the file list arrives after mount.
  useEffect(() => {
    setSelectedFile((prev) => prev ?? defaultFile(files, initialFile));
  }, [files, initialFile]);

  useEffect(() => {
    if (!selectedFile) {
      setAst(null);
      return;
    }
    let alive = true;
    setLoading(true);
    setError(null);
    setNoAst(false);
    setAst(null);
    setSelectedPath(null);
    setSelectedNode(null);
    api
      .getFileAst(jobId, selectedFile)
      .then((res) => {
        if (alive) setAst(res);
      })
      .catch((err) => {
        if (!alive) return;
        if (err instanceof ApiError && err.status === 409) {
          setNoAst(true);
        } else {
          setError(err instanceof Error ? err : new Error(String(err)));
        }
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [jobId, selectedFile, reloadTick]);

  const selectedFileMeta = useMemo(
    () => files.find((f) => f.file_path === selectedFile) ?? null,
    [files, selectedFile],
  );

  const nodeTotal = ast?.tree ? countDescendants(ast.tree) : 0;

  /**
   * Update the detail pane for the chosen record without re-running the scan.
   */
  function handleSelect(path: string[], node: AstNode) {
    setSelectedPath(path.join(' > '));
    setSelectedNode(node);
  }

  if (files.length === 0) {
    return (
      <section className="card" aria-label="AST explorer">
        <h2>AST explorer</h2>
        <p className="muted">No files were recorded for this scan, so there is nothing to explore.</p>
        {onClose ? (
          <button type="button" className="btn" onClick={onClose}>
            Back
          </button>
        ) : null}
      </section>
    );
  }

  return (
    <section className="card ast-explorer" aria-label="AST explorer">
      <div className="view-head">
        <h2>AST explorer</h2>
        {onClose ? (
          <button type="button" className="btn btn-small" onClick={onClose}>
            Back
          </button>
        ) : null}
      </div>
      <p className="muted">
        The parsed syntax tree for one file. Pick a node to see where it sits in the tree — there
        is no source-text view, so the line number and node path are what the tree can show.
      </p>

      <div className="filters-row ast-controls">
        <label>
          File
          <select
            className="input"
            value={selectedFile ?? ''}
            onChange={(e) => setSelectedFile(e.target.value || null)}
          >
            {files.map((f) => (
              <option key={f.file_path} value={f.file_path}>
                {f.file_path}
              </option>
            ))}
          </select>
        </label>
        <label>
          Search node type
          <input
            type="search"
            className="input"
            placeholder="e.g. FunctionDef"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
      </div>

      {loading ? (
        <p className="muted" aria-live="polite">
          <span className="spinner" aria-hidden="true" /> Loading the syntax tree…
        </p>
      ) : null}

      {error ? (
        <ErrorPanel
          title="Could not load the syntax tree"
          whatHappened="The syntax tree for this file could not be loaded, so there is nothing to show."
          why={error.message}
          whatToDo="Try another file, or start a new scan."
          error={error}
          retryLabel="Retry"
          onRetry={() => setReloadTick((t) => t + 1)}
        />
      ) : null}

      {noAst && selectedFile ? (
        <p className="empty-state-inline" role="status">
          This file type has no syntax tree. CodeScope parses Python and JavaScript/TypeScript
          files only — <span className="file-cell">{selectedFile}</span> is not one of those.
        </p>
      ) : null}

      {ast && !loading ? (
        <>
          <dl className="progress-stats ast-meta">
            <div>
              <dt>Language</dt>
              <dd>{ast.language ?? selectedFileMeta?.language ?? 'Not recorded'}</dd>
            </div>
            <div>
              <dt>Parser</dt>
              <dd>{parserLabel(ast.language ?? selectedFileMeta?.language ?? null)}</dd>
            </div>
            <div>
              <dt>Nodes</dt>
              <dd>{ast.node_count || nodeTotal}</dd>
            </div>
            <div>
              <dt>Max depth</dt>
              <dd>{ast.max_depth}</dd>
            </div>
          </dl>
          {ast.truncated ? (
            <p className="coverage-box" role="note">
              Showing a partial tree — this file has more nodes than the tree view can draw.
            </p>
          ) : null}
          {ast.has_error ? (
            <div className="warnings-box" role="alert">
              <strong>This file has a syntax error — the tree below may be partial.</strong>
              <p>{ast.error ?? 'The server reported a parse error without a message.'}</p>
            </div>
          ) : null}
          {ast.tree ? (
            <div className="ast-layout">
              <ul className="ast-tree">
                <TreeNode
                  node={ast.tree}
                  path={[ast.tree.type]}
                  depth={0}
                  search={search}
                  selectedPath={selectedPath}
                  onSelect={handleSelect}
                />
              </ul>
              <aside className="ast-detail" aria-live="polite">
                {selectedNode && selectedPath ? (
                  <>
                    <h3>Selected node</h3>
                    <p>
                      <strong>Path:</strong> <span className="file-cell">{selectedPath}</span>
                    </p>
                    <p>
                      <strong>Type:</strong> {selectedNode.type}
                    </p>
                    <p>
                      <strong>Line:</strong> {selectedNode.line ?? 'Not recorded'}
                      {selectedNode.col != null ? `, column ${selectedNode.col}` : ''}
                      {selectedNode.end_line != null ? ` to line ${selectedNode.end_line}` : ''}
                    </p>
                    <p>
                      <strong>Children:</strong> {(selectedNode.children ?? []).length}
                    </p>
                  </>
                ) : (
                  <p className="muted">Click a node in the tree to see its path and line number.</p>
                )}
              </aside>
            </div>
          ) : (
            <p className="muted">No tree was returned for this file.</p>
          )}
        </>
      ) : null}
    </section>
  );
}
