# Legacy Streamlit dashboard. Project input and review actions call scanner, store and fixer to
# display scan history and comparisons.
"""CodeScope Streamlit dashboard (Wave 4).

Run with:  streamlit run codescope/app.py
       or: python -m codescope serve [--port 8501]

Sections: scan input, summary, findings table (Apply / Cancel),
before/after re-scan proof, and an honest-limits box (proposal
Sections F-G). Static analysis only; uploaded code is never executed;
fixes are applied only to the working copy, never the original project.

scanner.py / store.py belong to other waves: every import of them is
guarded, so this page still renders with a clear "module not ready"
message instead of crashing when they are missing.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import streamlit as st

from codescope import fixer
from codescope.models import Finding

try:
    from codescope import scanner as _scanner
    SCANNER_ERROR = None
except ImportError as exc:  # scanner.py belongs to another wave
    _scanner = None
    SCANNER_ERROR = str(exc)

try:
    from codescope import store as _store
    STORE_ERROR = None
except ImportError as exc:  # store.py belongs to another wave
    _store = None
    STORE_ERROR = str(exc)

SEVERITIES = ("Critical", "High", "Medium", "Low")
DB_PATH = Path(__file__).resolve().parent.parent / "codescope.db"

st.set_page_config(page_title="CodeScope", layout="wide")

st.markdown(
    "<style>"
    "body { font-family: sans-serif; }"
    ".limits-box { border: 1px solid #888; padding: 12px; }"
    "</style>",
    unsafe_allow_html=True,
)

st.title("CodeScope — Project Analyzer")
st.write("Whole-project static analysis: errors, warnings and future errors "
         "in one dashboard. Uploaded code is never executed.")

# ---------------------------------------------------------------- session state
for key, default in {
    "scan_id": None,
    "findings": [],
    "source": "",
    "work_dir": "",
    "files_scanned": 0,
    "before_scan_id": None,
    "after_scan_id": None,
    "comparison": None,
    "cancelled": set(),
    "applied": set(),
}.items():
    if key not in st.session_state:
        st.session_state[key] = default


# Identify a finding across dashboard reruns without relying on its current row position.
# Called by _is_cancelled. Inputs: f. Returns tuple.
def _finding_key(f) -> tuple:
    return (f.file, f.line, f.rule_id)


# Check whether the reviewer already dismissed this finding in the active session.
# Called by Streamlit rerun. Inputs: f. Returns bool.
def _is_cancelled(f) -> bool:
    return _finding_key(f) in st.session_state["cancelled"]


# Called by Streamlit rerun. Inputs: scan_id, finding, status. Returns bool. Writes sqlite state.
def _set_status_in_store(scan_id, finding, status):
    """Persist a finding status in SQLite when store.py is ready."""
    if _store is None or scan_id is None:
        return False
    try:
        import sqlite3
        conn = sqlite3.connect(str(DB_PATH))
        try:
            if hasattr(_store, "update_finding_status"):
                _store.update_finding_status(conn, scan_id, finding, status)
                return True
            # Fall back to a direct status update on the findings table.
            conn.execute(
                "UPDATE findings SET status = ? "
                "WHERE scan_id = ? AND file = ? AND line = ? AND rule_id = ?",
                (status, scan_id, finding.file, finding.line, finding.rule_id))
            conn.commit()
            return True
        finally:
            conn.close()
    except Exception:
        return False


# Called by Streamlit rerun.
def _load_scan_history():
    """Return [(scan_id, source, ...)] from store, or [] if unavailable."""
    if _store is None:
        return []
    try:
        import sqlite3
        conn = sqlite3.connect(str(DB_PATH))
        try:
            return list(_store.list_scans(conn))
        finally:
            conn.close()
    except Exception:
        return []


# Called by Streamlit rerun. Inputs: scan_id. Returns None.
def _load_scan(scan_id):
    """Load one past scan's findings into session state."""
    if _store is None:
        st.error(f"store module not ready: {STORE_ERROR}")
        return
    try:
        import sqlite3
        conn = sqlite3.connect(str(DB_PATH))
        try:
            record = _store.get_scan(conn, scan_id)
        finally:
            conn.close()
    except Exception as exc:
        st.error(f"Could not load scan {scan_id}: {exc}")
        return
    if record is None:
        st.error(f"Scan {scan_id} not found.")
        return
    findings = record.get("findings", []) if isinstance(record, dict) else []
    st.session_state["scan_id"] = scan_id
    st.session_state["findings"] = [
        f if isinstance(f, Finding) else Finding.from_dict(f) for f in findings]
    st.session_state["files_scanned"] = record.get("files_scanned", 0) \
        if isinstance(record, dict) else 0
    st.session_state["files_total"] = record.get("files_total", 0) \
        if isinstance(record, dict) else 0
    st.session_state["source"] = record.get("source", "") \
        if isinstance(record, dict) else ""
    st.session_state["before_scan_id"] = scan_id
    st.session_state["comparison"] = None
    st.success(f"Loaded scan {scan_id}.")


# ------------------------------------------------------------------- scan input
st.header("1. Scan a project")
st.write("Give a public GitHub repository URL, or upload a ZIP of the "
         "deployed source code. The original is never changed: scanning and "
         "fixes happen on a separate working copy.")

if _scanner is None:
    st.warning(f"Scanner module not ready: {SCANNER_ERROR}. "
               "Scanning is unavailable until scanner.py is finished; "
               "the rest of this page still works.")
else:
    url = st.text_input("GitHub repository URL", placeholder="https://github.com/user/repo")
    uploaded = st.file_uploader("Or upload a ZIP file", type=["zip"])
    if st.button("Scan"):
        source = None
        tmp_zip = None
        if uploaded is not None:
            tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
            tmp.write(uploaded.getvalue())
            tmp.close()
            tmp_zip = tmp.name
            source = tmp_zip
        elif url.strip():
            source = url.strip()
        if not source:
            st.error("Enter a GitHub URL or upload a ZIP file first.")
        else:
            # A stable work_root keeps the working copy at a known path
            # (<work_root>/work) so fixes and re-scans can find it again.
            work_root = tempfile.mkdtemp(prefix="codescope-")
            with st.spinner("Scanning… this may take a while for large projects."):
                try:
                    result = _scanner.scan(source, db_path=str(DB_PATH),
                                           work_root=work_root)
                except Exception as exc:
                    st.error(f"Scan failed: {exc}")
                    result = None
            if result is not None:
                if any("source preparation failed" in w
                       for w in (result.get("warnings") or [])):
                    st.error("Scan failed: could not prepare the source. "
                             "Give a GitHub URL or a .zip file.")
                    result = None
            if result is not None:
                st.session_state["scan_id"] = result.get("scan_id")
                st.session_state["before_scan_id"] = result.get("scan_id")
                st.session_state["findings"] = result.get("findings", [])
                st.session_state["files_scanned"] = result.get("files_scanned", 0)
                st.session_state["files_total"] = result.get("files_total", 0)
                st.session_state["source"] = source
                st.session_state["work_dir"] = str(Path(work_root) / "work")
                st.session_state["comparison"] = None
                st.session_state["cancelled"] = set()
                st.session_state["applied"] = set()
                st.success(
                    f"Scan {result.get('scan_id')} complete: "
                    f"{result.get('files_scanned', 0)} source files "
                    f"(of {result.get('files_total', 0)} files in project), "
                    f"{len(result.get('findings', []))} findings.")

# ---------------------------------------------------------------------- summary
st.header("2. Summary")
findings = st.session_state["findings"]
if findings:
    total = len(findings)
    by_sev = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
    c1, c2, c3 = st.columns(3)
    c1.metric("Total findings", total)
    c2.metric("Source files scanned", st.session_state["files_scanned"])
    c3.metric("Scan ID", str(st.session_state["scan_id"]))
    st.write(
        f"Files in project: {st.session_state.get('files_total', 0)}; "
        f"files with findings: "
        f"{len({f.file for f in findings if f.file})}. "
        f"\"Source files scanned\" is the source + manifest files the "
        f"own rules analysed; the tools also report on the other files "
        f"in the project (lockfiles, workflow YAML, docs assets).")
    st.write("By severity: " + ", ".join(f"{s}: {by_sev[s]}" for s in SEVERITIES))
    st.write("By category: " + ", ".join(f"{c}: {n}" for c, n in sorted(by_cat.items())))
else:
    st.write("No scan loaded yet. Run a scan above, or pick a past scan below.")

st.subheader("Scan history")
if _store is None:
    st.write(f"Scan history unavailable: store module not ready ({STORE_ERROR}).")
else:
    history = _load_scan_history()
    if not history:
        st.write("No past scans stored yet.")
    else:
        labels = {}
        for row in history:
            if isinstance(row, dict):
                sid, src = row.get("id"), row.get("source", "")
            else:  # tuple/list row
                sid, src = row[0], row[1]
            labels[sid] = f"Scan {sid} — {src}"
        chosen = st.selectbox("Select a past scan to view",
                              options=list(labels.keys()),
                              format_func=lambda sid: labels[sid])
        if st.button("Load selected scan"):
            _load_scan(chosen)

# --------------------------------------------------------------- findings table
st.header("3. Findings")
if findings:
    sev_filter = st.selectbox("Severity", ["All"] + list(SEVERITIES))
    cat_filter = st.selectbox(
        "Category", ["All"] + sorted({f.category for f in findings}))
    tool_filter = st.selectbox(
        "Tool", ["All"] + sorted({f.tool for f in findings}))
    file_filter = st.selectbox(
        "File", ["All"] + sorted({f.file for f in findings}))

    visible = [f for f in findings
               if (sev_filter == "All" or f.severity == sev_filter)
               and (cat_filter == "All" or f.category == cat_filter)
               and (tool_filter == "All" or f.tool == tool_filter)
               and (file_filter == "All" or f.file == file_filter)]
    st.write(f"Showing {len(visible)} of {len(findings)} findings.")

    for idx, f in enumerate(visible):
        key = _finding_key(f)
        status = "cancelled" if key in st.session_state["cancelled"] \
            else "applied" if key in st.session_state["applied"] \
            else f.status
        cols = st.columns([3, 1, 1, 1, 3, 2, 1, 1])
        cols[0].write(f.file)
        cols[1].write(str(f.line))
        cols[2].write(f.rule_id)
        cols[3].write(f.severity)
        cols[4].write(f.message)
        cols[5].write(f.fix or "—")
        if status == "cancelled":
            cols[6].write("Cancelled")
            cols[7].write("")
        elif f.safe_fix:
            if cols[6].button("Apply", key=f"apply-{idx}-{f.rule_id}-{f.line}"):
                root = st.session_state["work_dir"] or "."
                preview = fixer.preview_fix(root, f)
                if preview:
                    st.code(preview)
                if fixer.apply_safe_fix(root, f):
                    st.session_state["applied"].add(key)
                    _set_status_in_store(st.session_state["scan_id"], f, "applied")
                    st.success(f"Applied fix for {f.file}:{f.line} {f.rule_id}. "
                               "Re-scan below to verify it.")
                else:
                    st.error("Fix was not applied (see the reason above). "
                             "Manual fix only.")
            if cols[7].button("Cancel", key=f"cancel-{idx}-{f.rule_id}-{f.line}"):
                st.session_state["cancelled"].add(key)
                _set_status_in_store(st.session_state["scan_id"], f, "cancelled")
                st.rerun()
        else:
            cols[6].write("Manual fix — see suggestion")
            if cols[7].button("Cancel", key=f"cancel-{idx}-{f.rule_id}-{f.line}"):
                st.session_state["cancelled"].add(key)
                _set_status_in_store(st.session_state["scan_id"], f, "cancelled")
                st.rerun()
else:
    st.write("No findings to show.")

# --------------------------------------------------------------- before / after
st.header("4. Before / after — re-scan proof")
if _scanner is None:
    st.write(f"Re-scan unavailable: scanner module not ready ({SCANNER_ERROR}).")
elif st.session_state["before_scan_id"] is None:
    st.write("Run a scan first, then apply a fix and re-scan here.")
else:
    if st.button("Re-scan working copy"):
        work_dir = st.session_state["work_dir"]
        if not work_dir or not Path(work_dir).is_dir():
            st.error("The working-copy location is unknown; run a fresh scan first.")
        else:
            # scanner.scan only accepts a URL or a ZIP, so the modified
            # working copy is re-scanned via a temporary ZIP of it.
            import zipfile
            tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
            tmp.close()
            with zipfile.ZipFile(tmp.name, "w", zipfile.ZIP_DEFLATED) as zf:
                for path in sorted(Path(work_dir).rglob("*")):
                    if path.is_file():
                        zf.write(path, path.relative_to(work_dir).as_posix())
            new_root = tempfile.mkdtemp(prefix="codescope-")
            with st.spinner("Re-scanning…"):
                try:
                    result = _scanner.scan(tmp.name, db_path=str(DB_PATH),
                                           work_root=new_root)
                except Exception as exc:
                    st.error(f"Re-scan failed: {exc}")
                    result = None
                finally:
                    Path(tmp.name).unlink(missing_ok=True)
            if result is not None:
                after_id = result.get("scan_id")
                st.session_state["after_scan_id"] = after_id
                st.session_state["work_dir"] = str(Path(new_root) / "work")
                try:
                    comparison = fixer.rescan_compare(
                        str(DB_PATH), st.session_state["before_scan_id"], after_id)
                    st.session_state["comparison"] = comparison
                    st.session_state["findings"] = result.get("findings", [])
                    st.session_state["scan_id"] = after_id
                except (FileNotFoundError, ValueError) as exc:
                    st.error(f"Could not compare scans: {exc}")
    comp = st.session_state["comparison"]
    if comp:
        st.write(f"Resolved: {comp['resolved']} — "
                 f"Remaining: {comp['remaining']}")
        if comp["resolved_findings"]:
            st.subheader("Resolved")
            for f in comp["resolved_findings"]:
                st.write(f"{f.get('file')}:{f.get('line')} {f.get('rule_id')} — "
                         f"{f.get('message', '')}")
        if comp["remaining_findings"]:
            st.subheader("Still remaining")
            for f in comp["remaining_findings"]:
                st.write(f"{f.get('file')}:{f.get('line')} {f.get('rule_id')} — "
                         f"{f.get('message', '')}")

# ---------------------------------------------------------------- honest limits
st.header("Honest limits")
st.markdown(
    '<div class="limits-box">'
    "<b>What CodeScope does not do:</b>"
    "<ul>"
    "<li>Static analysis only — it reads code, it never executes uploaded code.</li>"
    "<li>Deployed source only — it does not analyze compiled or minified build output.</li>"
    "<li>Safe fixes only — linter/formatter fixes and patch/minor dependency bumps, "
    "applied only after you approve them, only on the working copy. "
    "Logic errors and refactoring are manual fixes.</li>"
    "<li>Findings are possible problems found without running the code, "
    "not a guarantee that every real failure is found.</li>"
    "</ul></div>",
    unsafe_allow_html=True,
)
