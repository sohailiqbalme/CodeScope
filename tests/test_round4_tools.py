# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4 (external tools / normalizer).

Both directions for every fix: the false / wrong-severity shape
must drop or cap as designed, the true production shape must
still fire. Fixtures are synthetic and generic; no
secret-shaped literals.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_ruff_style_families_are_low, test_biome_aria_props_dynamic_role. Inputs: root,
# rel, text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_aria_props_dynamic_role, test_biome_no_important_styles_low. Inputs: root,
# diags. Returns normalize result.
def _biome(root, diags):
    """diags: [(rel, category, severity, line, message)]"""
    raw = json.dumps({"diagnostics": [{
        "severity": severity,
        "message": message,
        "category": category,
        "location": {"path": str(root / rel),
                     "start": {"line": line, "column": 1},
                     "end": {"line": line, "column": 2}},
    } for rel, category, severity, line, message in diags]})
    return normalizer.normalize("biome", raw, root)


# Called by test_semgrep_len_plain_all_still_fires, test_semgrep_len_returning_count_not_len_all.
# Inputs: root, rel, check_id, line. Returns normalize result.
def _semgrep(root, rel, check_id, line=1):
    raw = json.dumps({"results": [{
        "check_id": check_id,
        "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": "WARNING", "message": f"{check_id} hit"},
    }]})
    return normalizer.normalize("semgrep", raw, root)


_CRED_RULE = ("python.lang.security.audit.logging."
              "logger-credential-leak."
              "python-logger-credential-disclosure")
_LEN_RULE = ("python.sqlalchemy.performance."
             "performance-improvements.len-all-count")


# ------------------------------------------------------------- semgrep

# Check that semgrep logger redacted token not disclosure.
def test_semgrep_logger_redacted_token_not_disclosure(tmp_path):
    _write(tmp_path, "mail.py",
           "def send(to_email, token):\n"
           "    del token  # Never log raw reset tokens.\n"
           "    logger.info('queued for %s "
           "(token redacted from logs)', to_email)\n")
    assert _semgrep(tmp_path, "mail.py", _CRED_RULE, line=3) == []


# Check that semgrep logger token count not disclosure.
def test_semgrep_logger_token_count_not_disclosure(tmp_path):
    _write(tmp_path, "call_log.py",
           "def log_call(record):\n"
           "    logger.info('llm_call model=%s tokens=%d "
           "latency=%.1f', record.model, record.tokens_used,\n"
           "                record.latency)\n")
    assert _semgrep(tmp_path, "call_log.py", _CRED_RULE, line=2) == []


# Check that semgrep logger real credential still fires.
def test_semgrep_logger_real_credential_still_fires(tmp_path):
    # The credential itself passed to the logger, however the
    # message is worded, is the real disclosure.
    _write(tmp_path, "leak.py",
           "def send(token):\n"
           "    logger.info('token redacted from logs: %s', token)\n"
           "def send2(user):\n"
           "    logger.info('password=%s', user.password)\n"
           "def send3(token):\n"
           "    logger.info(f'token={token}')\n")
    for line in (2, 4, 6):
        findings = _semgrep(tmp_path, "leak.py", _CRED_RULE, line=line)
        assert len(findings) == 1, line
        assert findings[0].severity == "Medium"


# Check that semgrep len returning count not len all.
def test_semgrep_len_returning_count_not_len_all(tmp_path):
    _write(tmp_path, "repo.py",
           "def insert(db, stmt):\n"
           "    inserted = len(db.execute(\n"
           "        insert_stmt.on_conflict_do_nothing()\n"
           "        .returning(rows.c.id)).scalars().all())\n"
           "    return inserted\n")
    assert _semgrep(tmp_path, "repo.py", _LEN_RULE, line=2) == []


# Check that semgrep len plain all still fires.
def test_semgrep_len_plain_all_still_fires(tmp_path):
    _write(tmp_path, "repo.py",
           "def count(db):\n"
           "    return len(db.query(Row).all())\n")
    findings = _semgrep(tmp_path, "repo.py", _LEN_RULE, line=2)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# ------------------------------------------------------------- ruff

# Called by test_ruff_style_families_are_low, test_ruff_correctness_and_security_keep_severity.
# Inputs: root, codes. Returns normalize result.
def _ruff(root, codes):
    raw = json.dumps([{
        "code": code,
        "filename": str(root / "app.py"),
        "location": {"row": index + 1, "column": 1},
        "message": f"{code} finding",
        "fix": None,
    } for index, code in enumerate(codes)])
    return normalizer.normalize("ruff", raw, root)


# Expected classification for ruff style families are: Low.
def test_ruff_style_families_are_low(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    codes = ["I001", "E501", "W291", "D103", "UP035", "C408",
             "SIM102", "F401", "F841"]
    findings = _ruff(tmp_path, codes)
    assert [f.rule_id for f in findings] == codes
    assert all(f.severity == "Low" for f in findings), findings


# Check that ruff correctness and security keep severity.
def test_ruff_correctness_and_security_keep_severity(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    by_code = {f.rule_id: f for f in _ruff(
        tmp_path, ["F821", "F601", "S105", "B006", "E999", "PLE0604"])}
    assert by_code["F821"].severity == "High"      # undefined name
    assert by_code["F601"].severity == "Medium"    # dict key repeat
    assert by_code["S105"].severity == "Medium"    # bandit security
    assert by_code["B006"].severity == "Medium"    # bugbear
    assert by_code["PLE0604"].severity == "Medium"  # pylint error
    # E999 keeps the canonical SYNTAX identity at Critical.
    assert by_code["SYNTAX"].severity == "Critical"


# ------------------------------------------------------------- trivy

# Expected classification for trivy ds0002 root user medium not: High.
def test_trivy_ds0002_root_user_medium_not_high(tmp_path):
    _write(tmp_path, "Dockerfile",
           "FROM python:3.12\nCMD [\"python\", \"app.py\"]\n")
    raw = json.dumps({"Results": [{
        "Target": "Dockerfile",
        "Misconfigurations": [
            {"ID": "DS-0002", "Severity": "HIGH",
             "Title": "Image user should not be 'root'"},
            {"ID": "DS-0026", "Severity": "LOW",
             "Title": "No HEALTHCHECK defined"},
        ]}]})
    by_id = {f.rule_id: f
             for f in normalizer.normalize("trivy", raw, tmp_path)}
    # Still reported (the image really runs as root), at Medium.
    assert by_id["DS-0002"].severity == "Medium"
    assert "container-hardening" in by_id["DS-0002"].message
    # The verified-true Low healthcheck finding is untouched.
    assert by_id["DS-0026"].severity == "Low"


# ------------------------------------------------- biome exhaustive deps

_HOOK = "lint/correctness/useExhaustiveDependencies"
_MISSING = "This hook does not specify its dependency on load."
_EXTRA = "This hook specifies more dependencies than necessary: attempt."


# Expected classification for biome exhaustive extra trigger dep: excluded.
def test_biome_exhaustive_extra_trigger_dep_dropped(tmp_path):
    _write(tmp_path, "src/screen.tsx",
           "export function Screen({ attempt }) {\n"
           "  useEffect(() => { load(); }, [attempt]);\n"
           "  return null;\n"
           "}\n")
    assert _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 2, _EXTRA)]) == []


# Check that biome exhaustive missing dep still fires.
def test_biome_exhaustive_missing_dep_still_fires(tmp_path):
    _write(tmp_path, "src/screen.tsx",
           "export function Screen() {\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 2, _MISSING)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Check that biome exhaustive eslint disable honoured.
def test_biome_exhaustive_eslint_disable_honoured(tmp_path):
    # Suppression inside the hook, above the dependency array
    # (the intentional-omission shape), and the next-line form.
    _write(tmp_path, "src/a.tsx",
           "export function A() {\n"
           "  useEffect(() => {\n"
           "    load();\n"
           "    // Session hydration runs once on mount.\n"
           "    // eslint-disable-next-line "
           "react-hooks/exhaustive-deps\n"
           "  }, []);\n"
           "  return null;\n"
           "}\n")
    _write(tmp_path, "src/b.tsx",
           "export function B() {\n"
           "  // eslint-disable-next-line "
           "react-hooks/exhaustive-deps\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    _write(tmp_path, "src/c.tsx",
           "/* eslint-disable react-hooks/exhaustive-deps */\n"
           "export function C() {\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    for rel, line in (("src/a.tsx", 2), ("src/b.tsx", 3),
                      ("src/c.tsx", 3)):
        assert _biome(tmp_path, [(
            rel, _HOOK, "warning", line, _MISSING)]) == [], rel


# Check that biome exhaustive neighbour suppression does not leak.
def test_biome_exhaustive_neighbour_suppression_does_not_leak(tmp_path):
    # The second hook's suppression must not silence the first.
    _write(tmp_path, "src/screen.tsx",
           "export function Screen() {\n"
           "  useEffect(() => { load(); }, []);\n"
           "  // eslint-disable-next-line "
           "react-hooks/exhaustive-deps\n"
           "  useEffect(() => { save(); }, []);\n"
           "  return null;\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 2, _MISSING)])
    assert len(findings) == 1
    assert _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 4, _MISSING)]) == []


# ------------------------------------------------------------- biome a11y

# Check that biome valid anchor skip link with target.
def test_biome_valid_anchor_skip_link_with_target(tmp_path):
    _write(tmp_path, "src/app.tsx",
           "export function App() {\n"
           "  return (\n"
           "    <div>\n"
           "      <a href=\"#main-content\">Skip to content</a>\n"
           "      <main id=\"main-content\">Body</main>\n"
           "    </div>\n"
           "  );\n"
           "}\n")
    rule = "lint/a11y/useValidAnchor"
    assert _biome(tmp_path, [(
        "src/app.tsx", rule, "warning", 4,
        "Use a button element instead of an a element.")]) == []
    # No such target in the file: still reported.
    _write(tmp_path, "src/broken.tsx",
           "export const link = <a href=\"#nowhere\">Go</a>;\n")
    findings = _biome(tmp_path, [(
        "src/broken.tsx", rule, "warning", 1,
        "Use a button element instead of an a element.")])
    assert len(findings) == 1


# Check that biome noninteractive tabindex scroll region.
def test_biome_noninteractive_tabindex_scroll_region(tmp_path):
    _write(tmp_path, "src/table.tsx",
           "export function Table() {\n"
           "  return (\n"
           "    <div className=\"table-scroll\" tabIndex={0}\n"
           "         role=\"region\" aria-label=\"Results table\">\n"
           "      rows\n"
           "    </div>\n"
           "  );\n"
           "}\n")
    rule = "lint/a11y/noNoninteractiveTabindex"
    message = "The HTML element div is non-interactive."
    assert _biome(tmp_path, [(
        "src/table.tsx", rule, "warning", 3, message)]) == []
    # A bare tab stop with no region role/name still fires.
    _write(tmp_path, "src/plain.tsx",
           "export const box = <div tabIndex={0}>text</div>;\n")
    findings = _biome(tmp_path, [(
        "src/plain.tsx", rule, "warning", 1, message)])
    assert len(findings) == 1


# Check that biome aria props dynamic role.
def test_biome_aria_props_dynamic_role(tmp_path):
    _write(tmp_path, "src/mock.tsx",
           "export function View({ accessibilityRole, label }) {\n"
           "  return (\n"
           "    <div role={accessibilityRole ?? \"region\"}\n"
           "         aria-label={label} />\n"
           "  );\n"
           "}\n")
    rule = "lint/a11y/useAriaPropsSupportedByRole"
    message = "The ARIA attribute 'aria-label' is not supported."
    assert _biome(tmp_path, [(
        "src/mock.tsx", rule, "warning", 3, message)]) == []
    # Static/implicit role: Biome's judgement stands.
    _write(tmp_path, "src/plain.tsx",
           "export const box = <div aria-label=\"x\" />;\n")
    findings = _biome(tmp_path, [(
        "src/plain.tsx", rule, "warning", 1, message)])
    assert len(findings) == 1


# Check that biome react native raw text wrapper.
def test_biome_react_native_raw_text_wrapper(tmp_path):
    _write(tmp_path, "src/label.tsx",
           "export function Label({ mode }) {\n"
           "  return <ThemedText>{`${mode}: dark`}</ThemedText>;\n"
           "}\n")
    rule = "lint/correctness/noReactNativeRawText"
    message = "Raw text cannot be used outside of a <Text> tag."
    assert _biome(tmp_path, [(
        "src/label.tsx", rule, "warning", 2, message)]) == []
    # Raw text in a View is the real bug and still fires.
    _write(tmp_path, "src/plain.tsx",
           "export function Plain() {\n"
           "  return <View>hello</View>;\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "src/plain.tsx", rule, "warning", 2, message)])
    assert len(findings) == 1


# Expected classification for biome no important styles: Low.
def test_biome_no_important_styles_low(tmp_path):
    _write(tmp_path, "src/index.css",
           "@media (prefers-reduced-motion: reduce) {\n"
           "  * { animation: none !important; }\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "src/index.css", "lint/complexity/noImportantStyles",
        "error", 2, "Avoid the use of the !important style.")])
    assert len(findings) == 1  # still reported
    assert findings[0].severity == "Low"
