export type ScanMode = "quick" | "standard" | "deep";
export type Severity = "Critical" | "High" | "Medium" | "Low";

export interface Finding {
  index?: number;
  tool: string;
  rule_id: string;
  category: string;
  severity: Severity;
  file: string;
  line: number;
  col: number;
  message: string;
  fix: string;
  safe_fix: boolean;
  status: string;
}

export interface SkippedCheck {
  check: string;
  label: string;
  reason: string;
}

export interface ScanSummary {
  total: number;
  by_severity: Record<Severity, number>;
  by_category: Record<string, number>;
  by_tool: Record<string, number>;
  by_rule: Record<string, number>;
}

export interface StagePerf {
  name: string;
  duration_ms?: number;
  files?: number;
  findings?: number;
  status?: string;
}

export interface ScanResult {
  contract_version: string;
  engine_version: string;
  scan_id: number;
  workspace: string;
  db_path: string;
  mode: ScanMode;
  full_audit: boolean;
  duration_seconds: number;
  files_scanned: number;
  files_total: number;
  files_with_findings: number;
  warnings: string[];
  skipped_checks: SkippedCheck[];
  cache: Record<string, unknown>;
  performance: {
    total_duration_ms?: number | null;
    peak_rss_kib?: number | null;
    stages?: StagePerf[];
  };
  summary: ScanSummary;
  findings: Finding[];
}

export interface StructuredError {
  error: string;
  detail: string;
  what_to_do: string;
}

export interface ProgressEvent {
  type: "codescope_progress";
  event: "stage" | "tool" | "file_discovered" | "file_stage";
  stage: string;
  scanner_stage?: string;
  stage_index?: number;
  status?: string;
  tool?: string;
  file?: string;
  files_done?: number;
  files_total?: number | null;
  findings_so_far?: number;
  stage_done?: number;
  stage_total?: number;
  fraction?: number | null;
  elapsed?: number | null;
  findings?: number | null;
  elapsed_seconds: number;
}

export interface DoctorTool {
  key: string;
  name: string;
  binary: string;
  required_for_quick: boolean;
  required_for_standard: boolean;
  present: boolean;
  runnable: boolean;
  version: string | null;
  expected_version: string | null;
  path: string | null;
  error: string | null;
  install: {
    windows: string;
    macos: string;
    linux: string;
  };
}

export interface DoctorReport {
  contract_version: string;
  platform: {
    system: string;
    release: string;
    machine: string;
  };
  python: {
    version: string;
    executable: string;
    minimum: string;
    ok: boolean;
  };
  engine: {
    version: string;
    root: string;
    tree_sitter_available: boolean;
    tree_sitter_status: string;
    pdf_export_available: boolean;
    ok: boolean;
  };
  tools: DoctorTool[];
  summary: {
    quick_ready: boolean;
    quick_missing_optional_tools: string[];
    standard_ready: boolean;
    missing_tools: string[];
    broken_tools: string[];
  };
}

export interface FixProposeResult {
  contract_version: string;
  action: "propose";
  safe_fix: boolean;
  finding: Finding;
  preview: string;
  diff: string;
  refused_reason: string | null;
}

export interface FixApplyResult {
  contract_version?: string;
  action?: "apply";
  applied: boolean;
  finding?: Finding;
  file?: string;
  diff?: string;
  error?: string;
  detail?: string;
  what_to_do?: string;
}

export interface FixVerifyResult {
  contract_version: string;
  action: "verify";
  verdict: "resolved" | "still_present";
  before_scan_id: number;
  after_scan_id: number;
  resolved_count: number;
  remaining_count: number;
  finding: Finding;
  warnings: string[];
  summary: ScanSummary;
  findings: Finding[];
}

export interface AstNode {
  type: string;
  line: number | null;
  col: number | null;
  end_line: number | null;
  end_col?: number | null;
  name?: string;
  value?: string | number | boolean | null;
  text?: string;
  named?: boolean;
  children?: AstNode[];
}

export interface AstResult {
  contract_version: string;
  file: string;
  language: string;
  has_error: boolean;
  error: string | null;
  node_count: number;
  max_depth: number;
  truncated: boolean;
  tree: AstNode | null;
}

export interface SemanticNode {
  id: string;
  kind: "module" | "class" | "function" | "variable" | "import";
  name: string;
  file: string;
  line: number | null;
  params?: string[];
  min_args?: number;
  is_method?: boolean;
  calls?: string[];
  bases?: string[];
  module?: string;
  is_local?: boolean;
  names?: string[];
  level?: number;
}

export interface SemanticEdge {
  kind: "calls" | "imports" | "references";
  from: string;
  to: string | null;
  to_name?: string;
  module?: string;
  file: string;
  line: number | null;
}

export interface SemanticResult {
  contract_version: string;
  files: string[];
  nodes: SemanticNode[];
  edges: SemanticEdge[];
  flags: Record<
    string,
    Array<{
      rule_id?: string;
      file: string;
      line: number;
      message?: string;
      module?: string;
      name?: string;
    }>
  >;
  counts: {
    nodes: number;
    edges: number;
    functions: number;
    imports: number;
    modules: number;
  };
  truncated: boolean;
  limits: {
    max_nodes: number;
    max_edges: number;
  };
}

export interface BaselineEntry {
  key: string;
  file: string;
  rule_id: string;
  tool: string;
  message_snippet: string;
  reason: string;
  accepted_at: string;
}

export interface BaselineFile {
  version: number;
  entries: BaselineEntry[];
}

export interface CodeScopeSettings {
  mode: ScanMode;
  pythonPath: string;
  enginePath: string;
  runOnSave: boolean;
  excludedFolders: string[];
  severityThreshold: Severity;
  showContextCapped: boolean;
  scanTimeoutSeconds: number;
}
