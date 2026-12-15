# Converts server result dictionaries and selected findings to downloadable JSON, CSV, Markdown or
# PDF bytes.
"""CodeScope — scan result export (JSON / CSV / Markdown / PDF).

The export is built from exactly the dict the results endpoint
(``GET /api/scans/{job_id}/results``) returns, so an exported file
always agrees with what the Results screen shows. When the UI passes
its current filters, the export contains only the filtered findings
and says so in the file (and in the filename for CSV, which has no
header section to carry the note).

PDF is built with ReportLab (pure Python, no system dependency) using
Platypus flowables, so long finding tables paginate instead of being
clipped. No finding content is ever dropped to make a table fit: long
messages wrap onto extra lines.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import PurePosixPath

from .models import SEVERITIES

EXPORT_FORMATS = ("json", "csv", "markdown", "pdf")
_EXTENSIONS = {"json": "json", "csv": "csv", "markdown": "md", "pdf": "pdf"}
_MEDIA_TYPES = {
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "pdf": "application/pdf",
}
_CSV_COLUMNS = ("index", "file", "line", "severity", "category",
                "tool", "rule_id", "message", "fix")
_SEVERITY_COLOURS = {
    "Critical": "#b91c1c", "High": "#dc2626",
    "Medium": "#d97706", "Low": "#ca8a04",
}

# The severity words the API accepts in a filter, in any casing.
_VALID_SEVERITIES = {s.lower(): s for s in SEVERITIES}


# Inputs: raw. Returns list[str] | None. Raises ValueError.
def parse_severity_filter(raw: str | None) -> list[str] | None:
    """Parse a comma-separated severity filter into canonical names.

    Returns None when no filter was given. Raises ValueError naming
    the valid values for anything unrecognised, so the endpoint can
    answer with a structured error instead of silently exporting
    nothing.
    """
    if raw is None or not raw.strip():
        return None
    out = []
    for part in raw.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in _VALID_SEVERITIES:
            raise ValueError(
                "Unknown severity %r. Use one of: %s."
                % (part.strip(), ", ".join(SEVERITIES))
            )
        if _VALID_SEVERITIES[name] not in out:
            out.append(_VALID_SEVERITIES[name])
    return out or None


# Called by build_export. Inputs: findings, severity, tool, rule, search. Returns list[dict].
def apply_filters(findings: list[dict], severity: list[str] | None = None,
                  tool: str | None = None, rule: str | None = None,
                  search: str | None = None) -> list[dict]:
    """Keep the findings the Results screen would show for these filters.

    Mirrors the screen exactly: severity is a set (any of them),
    tool and rule are exact matches, search is a case-insensitive
    substring of file + message.
    """
    query = (search or "").strip().lower()
    kept = []
    for f in findings:
        if severity and f.get("severity") not in severity:
            continue
        if tool and f.get("tool") != tool:
            continue
        if rule and f.get("rule_id") != rule:
            continue
        if query and query not in (
                f"{f.get('file', '')} {f.get('message', '')}".lower()):
            continue
        kept.append(f)
    return kept


# Called by build_export. Inputs: severity, tool, rule, search. Returns str | None.
def describe_filters(severity: list[str] | None = None,
                     tool: str | None = None, rule: str | None = None,
                     search: str | None = None) -> str | None:
    """Plain-words description of the active filters, or None."""
    parts = []
    if severity:
        parts.append("Severity: " + ", ".join(severity))
    if tool:
        parts.append("Tool: " + tool)
    if rule:
        parts.append("Rule: " + rule)
    if search and search.strip():
        parts.append("Search: %r" % search.strip())
    return "; ".join(parts) if parts else None


# Called by build_export. Inputs: findings. Returns dict.
def summarize(findings: list[dict]) -> dict:
    """Summary counts computed from a finding list (same shape as the
    results endpoint: totals, by_severity with all four keys,
    by_category, by_tool, by_rule, files_with_findings)."""
    by_severity = {sev: 0 for sev in SEVERITIES}
    by_category: Counter = Counter()
    by_tool: Counter = Counter()
    by_rule: Counter = Counter()
    for f in findings:
        by_severity[f.get("severity", "Low")] = \
            by_severity.get(f.get("severity", "Low"), 0) + 1
        by_category[f.get("category", "")] += 1
        by_tool[f.get("tool", "")] += 1
        by_rule[f.get("rule_id", "")] += 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_category": dict(by_category),
        "by_tool": dict(by_tool),
        "by_rule": dict(by_rule),
        "files_with_findings": len({f.get("file") for f in findings
                                    if f.get("file")}),
    }


# Called by export_filename. Inputs: source. Returns str.
def _slug(source: str) -> str:
    """Short filesystem-safe slug from a scan source (URL or path)."""
    name = PurePosixPath(str(source or "project").rstrip("/")).name
    if name.endswith(".git"):
        name = name[:-4]
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-._") or "project"
    return slug[:60]


# Called by build_export. Inputs: results, fmt, filtered. Returns str.
def export_filename(results: dict, fmt: str,
                    filtered: bool = False) -> str:
    """e.g. ``codescope-sample-python-21.pdf`` (``-filtered`` appended
    when the export holds only a filtered subset)."""
    scan_id = results.get("scan_id", "")
    suffix = "-filtered" if filtered else ""
    return ("codescope-%s-%s%s.%s"
            % (_slug(results.get("source", "project")), scan_id, suffix,
               _EXTENSIONS[fmt]))


# Called by build_pdf, build_json. Inputs: results, summary, filter_note. Returns dict.
def _meta(results: dict, summary: dict,
          filter_note: str | None) -> dict:
    """The metadata block shared by every format."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "job_id": results.get("job_id"),
        "scan_id": results.get("scan_id"),
        "source": results.get("source"),
        "source_type": results.get("source_type"),
        "mode": results.get("mode", "standard"),
        "full_audit": results.get("full_audit", True),
        "skipped_checks": list(results.get("skipped_checks") or []),
        "files_scanned": results.get("files_scanned"),
        "files_total": results.get("files_total"),
        "files_with_findings": summary["files_with_findings"],
        "duration_seconds": results.get("duration_seconds"),
        "warnings": list(results.get("warnings") or []),
        "filters_applied": filter_note,
    }


# Called by build_export. Inputs: results, findings, summary, filter_note. Returns bytes.
def build_json(results: dict, findings: list[dict], summary: dict,
               filter_note: str | None) -> bytes:
    """The complete machine-readable result."""
    doc = {
        **_meta(results, summary, filter_note),
        "summary": {
            "total": summary["total"],
            "by_severity": summary["by_severity"],
            "by_category": summary["by_category"],
            "by_tool": summary["by_tool"],
            "by_rule": summary["by_rule"],
        },
        "findings": findings,
    }
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8")


# Called by build_export. Inputs: findings. Returns bytes.
def build_csv(findings: list[dict]) -> bytes:
    """One row per finding. A UTF-8 BOM is written first so Excel
    opens the file with the right encoding; Python's csv module
    reads it back with encoding='utf-8-sig' (and plain utf-8 keeps
    the BOM only on the first header cell, which is harmless)."""
    buf = io.StringIO(newline="")
    buf.write("\ufeff")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for f in findings:
        writer.writerow([
            f.get("index", ""),
            f.get("file", ""),
            f.get("line", ""),
            f.get("severity", ""),
            f.get("category", ""),
            f.get("tool", ""),
            f.get("rule_id", ""),
            f.get("message", ""),
            f.get("fix", "") or "",
        ])
    return buf.getvalue().encode("utf-8")


# Prevent a finding value from splitting a Markdown table cell.
# Called by _md_table, build_markdown. Inputs: text. Returns str.
def _md_escape(text: str) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


# Build the Markdown header, separator and escaped data rows for an export section.
# Called by build_markdown. Inputs: rows. Returns str.
def _md_table(rows: list[tuple[str, int]]) -> str:
    lines = ["| Item | Findings |", "| --- | ---: |"]
    for name, count in rows:
        lines.append("| %s | %d |" % (_md_escape(name), count))
    return "\n".join(lines)


# Called by build_export. Inputs: results, findings, summary, filter_note. Returns bytes.
def build_markdown(results: dict, findings: list[dict], summary: dict,
                   filter_note: str | None) -> bytes:
    """A readable report that can be pasted into a document or
    viewed on GitHub."""
    meta = _meta(results, summary, filter_note)
    lines = [
        "# CodeScope scan report",
        "",
        "Project: **%s**" % (meta["source"] or "unknown"),
        "Scan ID: `%s` · Mode: %s · Generated: %s"
        % (meta["scan_id"], meta["mode"], meta["generated_at"]),
        "",
    ]
    if filter_note:
        lines.append("> Filtered export — %s" % filter_note)
        lines.append("")
    lines += [
        "## Summary",
        "",
        "- Files scanned: %s of %s" % (meta["files_scanned"],
                                       meta["files_total"]),
        "- Files with findings: %s" % meta["files_with_findings"],
        "- Total findings: **%d**" % summary["total"],
        "- Duration: %s seconds" % (meta["duration_seconds"],),
    ]
    if meta["skipped_checks"]:
        lines.append("- Skipped checks (mode %s): %s"
                     % (meta["mode"],
                        ", ".join(c["check"] if isinstance(c, dict)
                                  else str(c)
                                  for c in meta["skipped_checks"])))
    if not meta["full_audit"]:
        lines.append("- This was a Quick scan, not a complete audit.")
    lines += [
        "",
        "## By severity",
        "",
        _md_table([(sev, summary["by_severity"].get(sev, 0))
                   for sev in SEVERITIES]),
        "",
        "## By category",
        "",
        _md_table(sorted(summary["by_category"].items(),
                         key=lambda kv: -kv[1]) or [("—", 0)]),
        "",
        "## By tool",
        "",
        _md_table(sorted(summary["by_tool"].items(),
                         key=lambda kv: -kv[1]) or [("—", 0)]),
        "",
        "## By rule",
        "",
        _md_table(sorted(summary["by_rule"].items(),
                         key=lambda kv: -kv[1]) or [("—", 0)]),
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings.")
    else:
        lines.append("| File | Line | Severity | Category | Tool | Rule | Message | Suggested fix |")
        lines.append("| --- | ---: | --- | --- | --- | --- | --- | --- |")
        for f in findings:
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
                _md_escape(f.get("file", "")),
                f.get("line", "") if f.get("line") is not None else "",
                f.get("severity", ""),
                _md_escape(f.get("category", "")),
                _md_escape(f.get("tool", "")),
                _md_escape(f.get("rule_id", "")),
                _md_escape(f.get("message", "")),
                _md_escape(f.get("fix", "")),
            ))
    if meta["warnings"]:
        lines += ["", "## Warnings", ""]
        lines += ["- %s" % w for w in meta["warnings"]]
    lines.append("")
    return ("\n".join(lines)).encode("utf-8")


# Called by build_export. Inputs: results, findings, summary, filter_note. Returns bytes.
def build_pdf(results: dict, findings: list[dict], summary: dict,
              filter_note: str | None) -> bytes:
    """A clean printable report (ReportLab Platypus, landscape A4).

    Imported lazily so the rest of the exporter — and the server —
    keeps working on a machine without ReportLab; the endpoint turns
    the missing library into a structured error instead of a crash.
    """
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate,
                                    Paragraph, Spacer, Table, TableStyle)

    meta = _meta(results, summary, filter_note)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ExportTitle", parent=styles["Title"],
                                 fontSize=20, spaceAfter=2 * mm)
    h2_style = ParagraphStyle("ExportH2", parent=styles["Heading2"],
                              fontSize=13, spaceBefore=5 * mm,
                              spaceAfter=2 * mm)
    body = ParagraphStyle("ExportBody", parent=styles["BodyText"],
                          fontSize=9, leading=12)
    small = ParagraphStyle("ExportSmall", parent=body, fontSize=8,
                           leading=10)
    cell = ParagraphStyle("ExportCell", parent=body, fontSize=7.5,
                          leading=9.5)
    cell_head = ParagraphStyle("ExportCellHead", parent=cell,
                               textColor=colors.white, fontName="Helvetica-Bold")

    # Called by kv_table, build_pdf. Inputs: text, style. Returns Paragraph result.
    def p(text, style=body):
        return Paragraph(str(text or ""), style)

    # Called by build_pdf. Inputs: rows. Returns t.
    def kv_table(rows):
        t = Table([[p(k, small), p(v, small)] for k, v in rows],
                  colWidths=[42 * mm, 118 * mm])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.HexColor("#d0d7de")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        return t

    # Called by build_pdf. Inputs: pairs. Returns t.
    def count_table(pairs):
        t = Table([[p("Item", cell_head), p("Findings", cell_head)]] +
                  [[p(k, small), p(str(v), small)] for k, v in pairs],
                  colWidths=[110 * mm, 50 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d0d7de")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        return t

    story = [
        p("CodeScope scan report", title_style),
        p("Project: %s" % (meta["source"] or "unknown")),
        p("Scan ID: %s · Mode: %s · Generated: %s"
          % (meta["scan_id"], meta["mode"], meta["generated_at"])),
        Spacer(1, 3 * mm),
    ]
    if filter_note:
        story.append(p("<b>Filtered export</b> — %s" % filter_note))
        story.append(Spacer(1, 2 * mm))
    story += [
        kv_table([
            ("Files scanned", "%s of %s" % (meta["files_scanned"],
                                            meta["files_total"])),
            ("Files with findings", str(meta["files_with_findings"])),
            ("Total findings", str(summary["total"])),
            ("Duration", "%s seconds" % (meta["duration_seconds"],)),
            ("Complete audit", "Yes" if meta["full_audit"]
             else "No — Quick scan"),
            ("Skipped checks", ", ".join(
                c["check"] if isinstance(c, dict) else str(c)
                for c in meta["skipped_checks"]) or "None"),
        ]),
        p("Findings by severity", h2_style),
        count_table([(sev, summary["by_severity"].get(sev, 0))
                     for sev in SEVERITIES]),
        p("Findings by category", h2_style),
        count_table(sorted(summary["by_category"].items(),
                           key=lambda kv: -kv[1]) or [("—", 0)]),
        p("Findings by tool", h2_style),
        count_table(sorted(summary["by_tool"].items(),
                           key=lambda kv: -kv[1]) or [("—", 0)]),
        p("Findings by rule", h2_style),
        count_table(sorted(summary["by_rule"].items(),
                           key=lambda kv: -kv[1]) or [("—", 0)]),
        p("Findings", h2_style),
    ]
    if not findings:
        story.append(p("No findings."))
    else:
        widths = [52 * mm, 12 * mm, 22 * mm, 24 * mm, 20 * mm, 22 * mm,
                  62 * mm, 57 * mm]
        header = [Paragraph(h, cell_head) for h in
                  ("File", "Line", "Severity", "Category", "Tool", "Rule",
                   "Message", "Suggested fix")]
        rows = [header]
        for f in findings:
            sev = str(f.get("severity", ""))
            colour = _SEVERITY_COLOURS.get(sev, "#111827")
            rows.append([
                Paragraph(str(f.get("file", "")), cell),
                Paragraph(str(f.get("line", "")), cell),
                Paragraph('<font color="%s"><b>%s</b></font>'
                          % (colour, sev), cell),
                Paragraph(str(f.get("category", "")), cell),
                Paragraph(str(f.get("tool", "")), cell),
                Paragraph(str(f.get("rule_id", "")), cell),
                Paragraph(str(f.get("message", "")), cell),
                Paragraph(str(f.get("fix", "") or ""), cell),
            ])
        table = Table(rows, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d0d7de")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        story.append(table)
    if meta["warnings"]:
        story.append(p("Warnings", h2_style))
        for w in meta["warnings"]:
            story.append(p("• %s" % w, small))

    # Inputs: canvas, doc. Returns None.
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#6b7280"))
        canvas.drawString(15 * mm, 12 * mm,
                          "CodeScope scan report — %s"
                          % (meta["source"] or ""))
        canvas.drawRightString(282 * mm, 12 * mm,
                               "Page %d" % doc.page)
        canvas.restoreState()

    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=landscape(A4),
                          leftMargin=15 * mm, rightMargin=15 * mm,
                          topMargin=15 * mm, bottomMargin=18 * mm,
                          title="CodeScope scan report — %s"
                                % (meta["source"] or ""),
                          author="CodeScope")
    frame = Frame(doc.leftMargin, doc.bottomMargin,
                  doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="page", frames=[frame],
                                       onPage=footer)])
    doc.build(story)
    return buf.getvalue()


# Inputs: results, fmt, severity, tool, rule, search. Returns tuple[bytes, str, str]. Raises
# ImportError, ValueError.
def build_export(results: dict, fmt: str, severity: list[str] | None = None,
                 tool: str | None = None, rule: str | None = None,
                 search: str | None = None) -> tuple[bytes, str, str]:
    """Build one export. Returns (content bytes, media type, filename).

    Raises ValueError for an unknown format (the endpoint turns it
    into a structured error) and ImportError when the PDF library is
    missing.
    """
    fmt = (fmt or "").lower()
    if fmt not in EXPORT_FORMATS:
        raise ValueError(
            "Unknown export format %r. Use one of: %s."
            % (fmt, ", ".join(EXPORT_FORMATS)))
    filter_note = describe_filters(severity, tool, rule, search)
    findings = apply_filters(results.get("findings") or [],
                             severity, tool, rule, search)
    summary = summarize(findings)
    filtered = filter_note is not None
    if fmt == "json":
        content = build_json(results, findings, summary, filter_note)
    elif fmt == "csv":
        content = build_csv(findings)
    elif fmt == "markdown":
        content = build_markdown(results, findings, summary, filter_note)
    else:
        try:
            content = build_pdf(results, findings, summary, filter_note)
        except ImportError:
            raise ImportError(
                "The PDF library (reportlab) is not installed, so a PDF "
                "report cannot be built. Install it with "
                "'pip install reportlab' and try again.")
    return content, _MEDIA_TYPES[fmt], export_filename(
        results, fmt, filtered)
