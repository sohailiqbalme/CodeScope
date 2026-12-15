"""Run CodeScope's classroom walkthrough from demo.bat or Python.

The parser and rules inspect synthetic programs. Scanner, exporter and fixer
operate on ZIP copies of samples and a temporary SQLite database. Only the
transcript survives. Pass --full to include checks that can contact registries.
"""
import argparse
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from codescope import exporter, fixer, parser, rules, scan_context, scanner, symbol_table


def show_front_end(root: Path) -> None:
    """Print parser and rule probes for main, writing fixtures under root.

    An unexpected parse result or diagnostic raises an assertion so the demo
    cannot silently present a missing grammar as successful analysis.
    """
    source = "x = 2 + 3 * 4"
    print("Tokens |", " ".join(parser.tokenize_python(source)))
    tree, error = parser.parse_file("case.py", source)
    assert not error, error
    expr = tree.body[0].value
    print("Python |", type(expr.op).__name__, "with right child", type(expr.right.op).__name__)
    # A non-ASCII literal makes a character count differ from a native byte offset.
    for ext in ("js", "ts", "tsx"):
        text = "const x = 'café';"
        tree, error = parser.parse_file("case." + ext, text)
        assert not error and tree.root_node.text == text.encode("utf-8"), error
        print(ext, "|", tree.root_node.type, tree.root_node.end_byte, "UTF-8 bytes")

    # Keep the input set explicit so one case cannot define a name in another.
    for label, text, wanted in [
        ("valid", "x = 1\nprint(x)", set()),
        ("syntax", "def bad(:", {"SYNTAX"}),
        ("undefined", "print(missing_name)", {"B1"}),
        ("duplicate", "def f():\n    return 1\ndef f():\n    return 2\nf()", {"B2"}),
        ("arity", "def f(x):\n    return x\nf(1, 2)", {"B3"}),
        ("import", "import codescope_missing_demo_library_001\nprint(codescope_missing_demo_library_001)", {"B4"}),
        ("annotation gap", "x: int = 'wrong'", set()),
    ]:
        files = ["case.py"]
        (root / files[0]).write_text(text, encoding="utf-8")
        ctx = scan_context.build_scan_context(root, files)
        table = symbol_table.build(root, files, context=ctx)
        ids = {f.rule_id for f in rules.run_all(root, files, table, context=ctx)}
        print(label, "|", ", ".join(sorted(ids)) or "no built-in finding")
        assert ids == wanted, (label, ids)
        ctx.clear()


def review(result: dict, db: Path, copy: Path) -> None:
    """Show four exports, fix F401 on the extracted copy and print rescan counts.

    Main passes the Python scan, database and temporary work tree. A missing
    finding, failed export or unsuccessful fix stops the demo with an error.
    """
    findings = result["findings"]
    data = {"source": "sample-python", "scan_id": result["scan_id"],
            "findings": [f.to_dict() for f in findings]}
    # Match by rule instead of a database row number, which varies between scans.
    selected = next(f for f in findings if f.rule_id == "F401" and f.file == "main.py")
    for fmt in ("json", "csv", "markdown", "pdf"):
        content, _, _ = exporter.build_export(data, fmt, rule="F401")
        if not content:
            raise RuntimeError(f"Empty {fmt} report")
    print("F401 | filtered JSON, CSV, Markdown and PDF generated in memory")
    if not fixer.apply_safe_fix(copy, selected):
        raise RuntimeError("The temporary copy was not fixed")
    follow = scanner.rescan(db, result["scan_id"], copy, mode="quick")
    diff, cache = follow["comparison"], follow["cache"]
    print(f"Verify | {diff['resolved']} resolved, {diff['remaining']} remaining, "
          f"{cache['reused']} files reused")
    assert any(f["rule_id"] == "F401" for f in diff["resolved_findings"])


def main() -> None:
    """Parse command-line flags and print the walkthrough on successful runs.

    The script entry point owns cleanup even if an analysis or assertion fails.
    Optional tool warnings are displayed alongside the affected sample.
    """
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--full", action="store_true", help="also run Standard and Python Deep")
    full = args.parse_args().full
    with TemporaryDirectory(prefix="codescope-demo-") as folder:
        root = Path(folder)
        show_front_end(root)
        names = ("sample-python", "sample-js", "sample-deps")
        for mode in (("quick", "standard", "deep") if full else ("quick",)):
            # Each scan extracts a pristine ZIP, even after the earlier Ruff edit.
            for name in (names[:1] if mode == "deep" else names):
                archive = shutil.make_archive(str(root / name), "zip", Path(__file__).parent / "samples" / name)
                dest = root / (name + "-" + mode)
                db = root / (dest.name + ".db")
                result = scanner.scan(archive, db_path=db, work_root=dest, mode=mode)
                ids = sorted({f.rule_id for f in result["findings"]})
                print(f"{mode} {name} | {len(result['findings'])} findings |", " ".join(ids))
                for warning in result.get("warnings") or []:
                    print("Warning |", warning)
                if mode == "quick" and name == "sample-python":
                    review(result, db, dest / "work")
    print("Finished | disposable copies removed")


if __name__ == "__main__":
    main()
