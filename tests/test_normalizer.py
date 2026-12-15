# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Normalizer: bad JSON never raises and returns []; valid input parses."""
import json

from codescope import normalizer


# Run the case in a disposable directory to isolate filesystem state.
def test_bad_json_returns_empty(tmp_path):
    """Malformed JSON returns [] for every JSON-based tool, never raises."""
    for tool in ("ruff", "semgrep", "biome", "gitleaks", "trivy", "osv-scanner"):
        assert normalizer.normalize(tool, "this is not json {", tmp_path) == []
        assert normalizer.normalize(tool, "", tmp_path) == []
        assert normalizer.normalize(tool, None, tmp_path) == []


# Run the case in a disposable directory to isolate filesystem state.
def test_unknown_tool_returns_empty(tmp_path):
    """An unknown tool name returns [] instead of raising."""
    assert normalizer.normalize("nosuchtool", "{}", tmp_path) == []


# Run the case in a disposable directory to isolate filesystem state.
def test_ruff_json_parses(tmp_path):
    """A real Ruff JSON shape becomes one Finding with the right fields."""
    raw = json.dumps([{
        "code": "F401",
        "message": "`os` imported but unused",
        "filename": str(tmp_path / "main.py"),
        "location": {"row": 3, "column": 8},
        "fix": {"applicability": "safe", "edits": [], "message": "Remove unused import"},
    }])
    findings = normalizer.normalize("ruff", raw, tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "ruff"
    assert f.rule_id == "F401"
    assert f.file == "main.py"
    assert f.line == 3
    assert f.safe_fix is True


# Run the case in a disposable directory to isolate filesystem state.
def test_lizard_bad_input_returns_empty(tmp_path):
    """Lizard's CSV parser returns [] on garbage instead of raising."""
    assert normalizer.normalize("lizard", "not,a,valid,row\n", tmp_path) == []


# --- Regression tests for the 2026-12-01 over-flagging fixes ---


# Called by test_biome_style_rules_dropped, test_biome_format_on_js_dropped. Inputs: path,
# category, severity, line. Returns str.
def _biome_raw(path: str, category: str, severity: str, line: int) -> str:
    """One Biome diagnostic in the real 2.6.9 --reporter=json shape."""
    return json.dumps({"diagnostics": [{
        "severity": severity,
        "message": f"{category} finding",
        "category": category,
        "location": {
            "path": path,
            "start": {"line": line, "column": 1},
            "end": {"line": line, "column": 2},
        },
    }]})


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_format_on_docs_dropped(tmp_path):
    """Biome: a formatting finding on README/docs/svg/yaml is noise —
    it is dropped, not reported."""
    for doc in ("README.md", "docs/guide.md", "logo.svg", "config.yml", "page.html"):
        findings = normalizer.normalize(
            "biome", _biome_raw(str(tmp_path / doc), "format", "error", 1), tmp_path)
        assert findings == [], f"Biome format on {doc} was not dropped"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_format_on_js_dropped(tmp_path):
    """Biome: a pure formatting finding on a real code file is dropped
    entirely (2026-12-01 round 2) — it carries no line number and no
    code-quality signal, and formatting is fixed mechanically by
    `biome check --write`. Real lint is still kept (next test)."""
    findings = normalizer.normalize(
        "biome", _biome_raw(str(tmp_path / "app.js"), "format", "error", 5), tmp_path)
    assert findings == [], "Biome format on a code file was not dropped"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_real_lint_on_js_kept(tmp_path):
    """Biome: a real lint finding on a code file is kept as reported —
    the docs/format filter must not hide real lint."""
    findings = normalizer.normalize(
        "biome",
        _biome_raw(str(tmp_path / "app.ts"), "lint/suspicious/noExplicitAny", "warning", 9),
        tmp_path,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "lint/suspicious/noExplicitAny"
    assert findings[0].severity == "Medium"
    assert findings[0].file == "app.ts"


# Called by test_jscpd_src_duplicate_kept, test_jscpd_docs_duplicate_dropped. Inputs: first,
# second, lines. Returns str.
def _jscpd_raw(first: str, second: str, lines: int = 10) -> str:
    """One jscpd duplicate in the real JSON shape."""
    return json.dumps({"duplicates": [{
        "firstFile": {"name": first, "start": 1},
        "secondFile": {"name": second, "start": 5},
        "lines": lines,
        "tokens": 50,
    }]})


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_test_file_duplicate_dropped(tmp_path):
    """jscpd: duplication between test files is normal setup code —
    it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "tests/test_a.py"), str(tmp_path / "tests/test_b.py")),
        tmp_path,
    )
    assert findings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_docs_duplicate_dropped(tmp_path):
    """jscpd: duplication in .po translation files and docs is not a
    code problem — it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "docs/a.po"), str(tmp_path / "docs/b.po")),
        tmp_path,
    )
    assert findings == []
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "docs/a.md"), str(tmp_path / "docs/b.md")),
        tmp_path,
    )
    assert findings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_same_file_duplicate_dropped(tmp_path):
    """jscpd: duplication inside ONE file (repeated wrappers, platform
    branches) is not a cross-file problem — it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "src/a.py"), str(tmp_path / "src/a.py")),
        tmp_path,
    )
    assert findings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_src_duplicate_kept(tmp_path):
    """jscpd: duplication between two real source files is still
    reported — the filter must not hide real duplication."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "src/a.py"), str(tmp_path / "src/b.py"), lines=12),
        tmp_path,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "jscpd-duplicate"
    assert findings[0].file == "src/a.py"
    assert "src/b.py" in findings[0].message


# --- Regression tests: 12-language test (2026-12-01) ---


# Called by test_jscpd_mid_file_duplicate_kept, test_jscpd_go_test_file_duplicate_dropped. Inputs:
# first, second, lines, first_start, second_start. Returns str.
def _jscpd_raw2(first: str, second: str, lines: int,
                first_start: int = 1, second_start: int = 1) -> str:
    """One jscpd duplicate with explicit fragment start lines."""
    return json.dumps({"duplicates": [{
        "firstFile": {"name": first, "start": first_start},
        "secondFile": {"name": second, "start": second_start},
        "lines": lines,
        "tokens": 50,
    }]})


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_go_test_file_duplicate_dropped(tmp_path):
    """jscpd: Go test files end in `_test.go` and sit at the repo root
    (no test/ directory) — cobra's 189 jscpd findings were all in
    `*_test.go` files the old rule did not recognise."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw2(str(tmp_path / "active_help_test.go"),
                    str(tmp_path / "completions_test.go"), lines=6),
        tmp_path,
    )
    assert findings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_test_class_and_test_dir_dropped(tmp_path):
    """jscpd: `*Test.java` / `*Tests.cs` files and `*Test`
    directories (Kotlin `commonTest`, `jvmTest`) are test code."""
    for first, second in (
        ("src/FooTest.java", "src/BarTest.java"),
        ("test/FooTests.cs", "test/BarTests.cs"),
        ("src/commonTest/kotlin/Foo.kt", "src/jvmTest/kotlin/Bar.kt"),
    ):
        findings = normalizer.normalize(
            "jscpd",
            _jscpd_raw2(str(tmp_path / first), str(tmp_path / second), lines=6),
            tmp_path,
        )
        assert findings == [], f"test duplicate kept for {first} / {second}"


_APACHE_HEADER = (
    "/*\n"
    " * Copyright 2024 Example\n"
    " *\n"
    " * Licensed under the Apache License, Version 2.0 (the \"License\");\n"
    " * you may not use this file except in compliance with the License.\n"
    " */\n"
    "\n"
    "package com.example;\n"
    "\n"
    "public class A {\n"
    "    public void run() {}\n"
    "}\n"
)


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_license_header_duplicate_dropped(tmp_path):
    """jscpd: the identical license header at the top of every file
    is not duplicated code — 230 of Slim's 342 findings and 75 of
    commons-cli's 156 were the header alone."""
    (tmp_path / "A.java").write_text(_APACHE_HEADER, encoding="utf-8")
    (tmp_path / "B.java").write_text(
        _APACHE_HEADER.replace("public class A", "public class B"),
        encoding="utf-8",
    )
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw2(str(tmp_path / "A.java"), str(tmp_path / "B.java"),
                    lines=6, first_start=1, second_start=1),
        tmp_path,
    )
    assert findings == [], "license-header duplicate was not dropped"


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_duplicate_past_the_header_is_kept(tmp_path):
    """jscpd: a duplicate that starts in the header but runs past it
    into identical real code is still reported — the filter must
    not hide real duplication that happens to start at line 1.
    (Superseded phase 2b: header + class/signature scaffold with
    zero identical code lines drops, like the header alone; the
    identical method body below is what keeps this clone.)"""
    body = ("    public int run(int value) {\n"
            "        int result = value * 2;\n"
            "        result = result + offset;\n"
            "        log(result);\n"
            "        return result;\n"
            "    }\n")
    (tmp_path / "A.java").write_text(
        _APACHE_HEADER.replace("    public void run() {}\n", body),
        encoding="utf-8")
    (tmp_path / "B.java").write_text(
        _APACHE_HEADER.replace("public class A", "public class B")
        .replace("    public void run() {}\n", body),
        encoding="utf-8",
    )
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw2(str(tmp_path / "A.java"), str(tmp_path / "B.java"),
                    lines=17, first_start=1, second_start=1),
        tmp_path,
    )
    assert len(findings) == 1, "header-plus-code duplicate was dropped"
    # Header + signature scaffold only (no identical body) drops.
    (tmp_path / "C.java").write_text(_APACHE_HEADER, encoding="utf-8")
    (tmp_path / "D.java").write_text(
        _APACHE_HEADER.replace("public class A", "public class D"),
        encoding="utf-8")
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw2(str(tmp_path / "C.java"), str(tmp_path / "D.java"),
                    lines=12, first_start=1, second_start=1),
        tmp_path,
    )
    assert findings == [], "header-plus-scaffold duplicate was kept"


# Run the case in a disposable directory to isolate filesystem state.
def test_jscpd_mid_file_duplicate_kept(tmp_path):
    """jscpd: a duplicate of identical logic in the middle of two
    files is real duplication, even when both files also share a
    header. (Superseded phase 2b: the old fixture's mid-file span
    was class/signature scaffold with zero identical code lines,
    which now drops; identical logic lines keep it.)"""
    body = ("    public int run(int value) {\n"
            "        int result = value * 2;\n"
            "        result = result + offset;\n"
            "        log(result);\n"
            "        return result;\n"
            "    }\n")
    (tmp_path / "A.java").write_text(
        _APACHE_HEADER.replace("    public void run() {}\n", body),
        encoding="utf-8")
    (tmp_path / "B.java").write_text(
        _APACHE_HEADER.replace("public class A", "public class B")
        .replace("    public void run() {}\n", body),
        encoding="utf-8",
    )
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw2(str(tmp_path / "A.java"), str(tmp_path / "B.java"),
                    lines=7, first_start=10, second_start=10),
        tmp_path,
    )
    assert len(findings) == 1, "mid-file duplicate was dropped"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_style_rules_dropped(tmp_path):
    """Biome: `lint/style/*` findings are style preferences, not
    defects — `noNonNullAssertion` alone fired 172 times on ky, a
    codebase that uses `!` deliberately throughout. Correctness and
    suspicious findings are still kept (see
    test_biome_real_lint_on_js_kept)."""
    for rule in ("lint/style/noNonNullAssertion", "lint/style/useTemplate",
                 "lint/style/useImportType"):
        findings = normalizer.normalize(
            "biome", _biome_raw(str(tmp_path / "app.ts"), rule, "warning", 3),
            tmp_path)
        assert findings == [], f"Biome style rule {rule} was not dropped"


# --- Regression tests: fix round 3 (2026-12-01) ---


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_docs_asset_files_dropped(tmp_path):
    """Biome: findings on documentation assets are dropped — all 32
    of commons-cli's remaining Biome findings were in
    ``src/site/resources/images/svg/`` (Maven-site diagram scripts),
    fmt's last one in ``doc/fmt.js``, requests' two in
    ``docs/_static/custom.css``. Real source files are kept."""
    for path in (
        "src/site/resources/images/svg/diagrams.js",
        "doc/fmt.js",
        "docs/_static/custom.css",
    ):
        findings = normalizer.normalize(
            "biome",
            _biome_raw(str(tmp_path / path),
                       "lint/correctness/noUnusedVariables", "warning", 3),
            tmp_path)
        assert findings == [], f"Biome finding on docs asset {path} was kept"
    findings = normalizer.normalize(
        "biome",
        _biome_raw(str(tmp_path / "source/index.js"),
                   "lint/correctness/noUnusedVariables", "warning", 3),
        tmp_path)
    assert len(findings) == 1, "Biome finding on real source was dropped"


# Run the case in a disposable directory to isolate filesystem state.
def test_lizard_kotlin_parses(tmp_path):
    """Lizard: Kotlin IS supported in this setup (1.26.1 ships a
    KotlinReader for .kt/.kts) — the turbine '0' was a true negative
    (200 Kotlin functions, max CCN 10, threshold 15), not missing
    support. A complex Kotlin function must produce a finding."""
    csv_text = (
        "38,18,151,1,38,"
        '"complex@1-38@' + str(tmp_path / "Sample.kt") + '",'
        '"' + str(tmp_path / "Sample.kt") + '",'
        '"complex","complex x : Int",1,38\n'
        "5,2,20,1,5,"
        '"simple@1-5@' + str(tmp_path / "Sample.kt") + '",'
        '"' + str(tmp_path / "Sample.kt") + '",'
        '"simple","simple",1,5\n'
    )
    findings = normalizer.normalize("lizard", csv_text, tmp_path)
    assert len(findings) == 1, f"expected one Kotlin CCN finding, got {findings}"
    assert findings[0].file == "Sample.kt"
    assert "18" in findings[0].message
