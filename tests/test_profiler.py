# Pytest regression coverage for profiler, scanner. Fixtures supply the inputs. Tests return no
# value and report mismatches through assertions.
"""Profiler tests (speed programme, Phase 2).

The profiler is instrumentation only: these tests prove it records
per-stage timings and fingerprints, emits a JSON report for a real
scan, and does not change the findings.
"""
import json
from pathlib import Path

from codescope import profiler as profiler_mod
from codescope import scanner
from codescope.profiler import ScanProfiler
from conftest import SAMPLES_DIR


# Check that profiler stage records timing and counts.
def test_profiler_stage_records_timing_and_counts():
    profiler = ScanProfiler(source="test")
    with profiler.stage("discovery") as st:
        st.files = 3
        st.n_bytes = 100
        st.findings = 2
    profiler.add("file_reading", 1.5, files=1, n_bytes=50)
    profiler.add("file_reading", 2.5, files=1, n_bytes=50)
    report = profiler.report()
    assert report["source"] == "test"
    assert report["total_duration_ms"] >= 0
    assert report["cache"] == {
        "hits": 0,
        "misses": 0,
        "note": "no cache exists yet — every file is read and "
                "parsed on every scan",
    }
    stages = {s["name"]: s for s in report["stages"]}
    assert stages["discovery"]["files"] == 3
    assert stages["discovery"]["bytes"] == 100
    assert stages["discovery"]["findings"] == 2
    assert stages["discovery"]["duration_ms"] >= 0
    assert stages["discovery"]["peak_rss_kib"] > 0
    # Buckets accumulate.
    assert stages["file_reading"]["duration_ms"] == 4.0
    assert stages["file_reading"]["files"] == 2
    assert stages["file_reading"]["bytes"] == 100
    # Stages are ordered by start offset.
    offsets = [s["started_offset_ms"] for s in report["stages"]]
    assert offsets == sorted(offsets)


# Check that profiler stage marks errors.
def test_profiler_stage_marks_errors(tmp_path):
    profiler = ScanProfiler(source="test")
    try:
        with profiler.stage("broken"):
            raise ValueError("boom")
    except ValueError:
        pass
    stages = {s["name"]: s for s in profiler.report()["stages"]}
    assert stages["broken"]["status"] == "error"


# Check that profiler fingerprint is deterministic.
def test_profiler_fingerprint_is_deterministic(tmp_path):
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    a.write_text("x = 1\n", encoding="utf-8")
    b.write_text("x = 2\n", encoding="utf-8")
    profiler = ScanProfiler(source="test")
    first = profiler.fingerprint(tmp_path, ["a.py", "b.py"])
    assert len(first) == 2
    assert first["a.py"] != first["b.py"]
    assert len(first["a.py"]) == 64  # SHA-256 hex
    second = ScanProfiler(source="test").fingerprint(
        tmp_path, ["a.py", "b.py"])
    assert first == second
    stages = {s["name"]: s for s in profiler.report()["stages"]}
    assert stages["fingerprinting"]["files"] == 2
    assert stages["fingerprinting"]["bytes"] == a.stat().st_size + b.stat().st_size
    assert profiler.report()["fingerprints"]["files"] == 2


# Check that scan emits performance report. Counts require all eight external programs.
def test_scan_emits_performance_report(tmp_path, require_all_tools):
    db_path = tmp_path / "perf.db"
    result = scanner.scan(str(SAMPLES_DIR / "sample-python"),
                          db_path=db_path)
    assert len(result["findings"]) == 13
    perf = result["performance"]
    assert perf["scan_id"] == result["scan_id"]
    assert perf["totals"]["files"] == result["files_scanned"]
    assert perf["totals"]["findings"] == len(result["findings"])
    assert perf["cache"]["hits"] == 0
    # Phase 4: a cold scan genuinely misses — every file is read and
    # parsed, and the misses are now counted (was 0/0: no cache yet).
    assert perf["cache"]["misses"] == result["files_scanned"]
    names = [s["name"] for s in perf["stages"]]
    # Every required stage is present.
    for required in (
        "source_prepare", "discovery", "filtering", "fingerprinting",
        "file_reading", "lexical_analysis", "python_parsing",
        "ast_processing", "symbol_table", "rule_syntax",
        "rule_r1", "rule_r2", "rule_r3", "rule_r4", "rule_r5",
        "rule_r6", "rule_r7", "rule_r8", "rule_r9", "rule_r10",
        "rule_b1_b2_b3_b5_b6", "rule_b4",
        "dependency_manifest_parsing",
        "tools", "dedup", "sqlite_persistence",
    ):
        assert required in names, f"missing stage {required}"
    # sample-python has no manifests, so the dependency stage returns
    # early: no usage scan, no registry lookups, no runtime-EOL stage.
    # (Those stages are exercised by the synth-big profiler run, which
    # has 105 dependencies — see AUDIT.md §7.)
    assert "dependency_runtime_eol" not in names
    for tool in ("semgrep", "trivy", "gitleaks", "ruff", "biome",
                 "lizard", "jscpd", "osv"):
        assert f"tool_{tool}" in names
        assert f"normalize_{tool}" in names
    # Every stage carries a duration and a peak-RSS reading.
    for stage in perf["stages"]:
        assert stage["duration_ms"] >= 0
        assert stage["peak_rss_kib"] > 0
    # The JSON file next to the DB parses and matches the report.
    perf_path = Path(result["performance_path"])
    assert perf_path.is_file()
    assert perf_path.parent == tmp_path
    assert perf_path.name == f"perf-scan-{result['scan_id']}.json"
    on_disk = json.loads(perf_path.read_text(encoding="utf-8"))
    assert on_disk["scan_id"] == result["scan_id"]
    assert [s["name"] for s in on_disk["stages"]] == names


# Run the case in a disposable directory to isolate filesystem state.
def test_profiler_does_not_change_findings(tmp_path):
    """Same rule findings with and without a profiler (fast path:
    symbol table + rules only — the full-scan count check lives in
    test_scan_emits_performance_report)."""
    from codescope import input as input_mod
    from codescope import rules, symbol_table

    # Select stable identity fields for comparisons independent of result order.
    # Called by local test harness. Inputs: finding. Returns tuple.
    def _key(finding):
        return (finding.tool, finding.rule_id, finding.file,
                finding.line, finding.message)

    root = SAMPLES_DIR / "sample-python"
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    plain = rules.run_all(root, files, table)
    profiled = rules.run_all(root, files, table,
                             profiler=ScanProfiler(source="sample-python"))
    assert sorted(map(_key, plain)) == sorted(map(_key, profiled))
