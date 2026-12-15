# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4b residuals (tools).

Both directions for every fix: the false shape must drop,
the true production shape must still fire. Fixtures are
synthetic and generic.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_biome_aria_role_default_param_dropped,
# test_biome_missing_t_with_language_dep_dropped. Inputs: root, rel, text. Returns path. Writes
# files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_aria_role_default_param_dropped,
# test_biome_missing_t_with_language_dep_dropped. Inputs: root, diags. Returns normalize result.
def _biome(root, diags):
    raw = json.dumps({"diagnostics": [{
        "severity": severity,
        "message": message,
        "category": category,
        "location": {"path": str(root / rel),
                     "start": {"line": line, "column": 1},
                     "end": {"line": line, "column": 2}},
    } for rel, category, severity, line, message in diags]})
    return normalizer.normalize("biome", raw, root)


# Called by test_semgrep_len_multiline_returning_not_len_all,
# test_semgrep_len_plain_all_still_fires_multiline. Inputs: root, rel, check_id, line. Returns
# normalize result.
def _semgrep(root, rel, check_id, line=1):
    raw = json.dumps({"results": [{
        "check_id": check_id,
        "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": "WARNING", "message": f"{check_id} hit"},
    }]})
    return normalizer.normalize("semgrep", raw, root)


_LEN_RULE = ("python.sqlalchemy.performance."
             "performance-improvements.len-all-count")
_HOOK = "lint/correctness/useExhaustiveDependencies"


# ------------------------------------------- residual 1: len-all-count

# Check that semgrep len multiline returning not len all.
def test_semgrep_len_multiline_returning_not_len_all(tmp_path):
    # The full parenthesised len(...) expression spans many
    # lines; .returning(/.all() sit far below the flagged line.
    _write(tmp_path, "repo.py",
           "def insert(db, rows, values):\n"
           "    inserted = len(\n"
           "        db.execute(\n"
           "            insert_stmt(rows)\n"
           "            .values(values)\n"
           "            .on_conflict_do_nothing()\n"
           "            .returning(rows.c.id)\n"
           "        )\n"
           "        .scalars()\n"
           "        .all()\n"
           "    )\n"
           "    return inserted\n")
    assert _semgrep(tmp_path, "repo.py", _LEN_RULE, line=2) == []


# Check that semgrep len plain all still fires multiline.
def test_semgrep_len_plain_all_still_fires_multiline(tmp_path):
    _write(tmp_path, "repo.py",
           "def count(db):\n"
           "    return len(\n"
           "        db.query(Row)\n"
           "        .filter(Row.active)\n"
           "        .all()\n"
           "    )\n")
    findings = _semgrep(tmp_path, "repo.py", _LEN_RULE, line=2)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Check that semgrep len returning neighbour does not silence.
def test_semgrep_len_returning_neighbour_does_not_silence(tmp_path):
    # A .returning( in the NEXT statement is not inside this
    # len(...) expression: the plain len(query.all()) fires.
    _write(tmp_path, "repo.py",
           "def count(db, rows):\n"
           "    total = len(db.query(Row).all())\n"
           "    db.execute(insert_stmt(rows).returning(rows.c.id))\n"
           "    return total\n")
    findings = _semgrep(tmp_path, "repo.py", _LEN_RULE, line=2)
    assert len(findings) == 1


# -------------------------------------- residual 2: exhaustive deps

# Expected classification for biome missing dep stable local function: excluded.
def test_biome_missing_dep_stable_local_function_dropped(tmp_path):
    # Unmemoized local function capturing only stable setters
    # and an import: adding it to deps refetches every render.
    _write(tmp_path, "src/screen.tsx",
           "import { fetchHistory } from \"./api\";\n"
           "export function Screen({ ticker }) {\n"
           "  const [history, setHistory] = useState(null);\n"
           "  const [error, setError] = useState(null);\n"
           "  const loadHistory = (showLoading) => {\n"
           "    if (showLoading) setError(null);\n"
           "    void fetchHistory().then(\n"
           "      (loaded) => setHistory(loaded),\n"
           "      (err) => setError(err),\n"
           "    );\n"
           "  };\n"
           "  useEffect(() => {\n"
           "    if (ticker !== null) loadHistory(true);\n"
           "  }, [ticker]);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on loadHistory."
    assert _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 12, message)]) == []


# Check that biome missing dep capturing state still fires.
def test_biome_missing_dep_capturing_state_still_fires(tmp_path):
    # The local function captures a state VALUE: it can go
    # stale, so the missing dependency is real.
    _write(tmp_path, "src/screen.tsx",
           "export function Screen() {\n"
           "  const [count, setCount] = useState(0);\n"
           "  const load = () => {\n"
           "    setCount(count + 1);\n"
           "  };\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on load."
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 6, message)])
    assert len(findings) == 1


# Check that biome missing dep capturing prop still fires.
def test_biome_missing_dep_capturing_prop_still_fires(tmp_path):
    _write(tmp_path, "src/screen.tsx",
           "import { fetchUser } from \"./api\";\n"
           "export function Screen({ userId }) {\n"
           "  const [user, setUser] = useState(null);\n"
           "  const load = () => {\n"
           "    void fetchUser(userId).then(setUser);\n"
           "  };\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on load."
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 7, message)])
    assert len(findings) == 1


# Check that biome missing dep memoized function still fires.
def test_biome_missing_dep_memoized_function_still_fires(tmp_path):
    # A useCallback function's identity is meaningful: the
    # effect must list it.
    _write(tmp_path, "src/screen.tsx",
           "import { fetchHistory } from \"./api\";\n"
           "export function Screen({ ticker }) {\n"
           "  const [history, setHistory] = useState(null);\n"
           "  const load = useCallback(() => {\n"
           "    void fetchHistory(ticker).then(setHistory);\n"
           "  }, [ticker]);\n"
           "  useEffect(() => { load(); }, []);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on load."
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 7, message)])
    assert len(findings) == 1


# Expected classification for biome missing t with language dep: excluded.
def test_biome_missing_t_with_language_dep_dropped(tmp_path):
    _write(tmp_path, "src/tape.tsx",
           "export function Tape() {\n"
           "  const { t, i18n } = useTranslation();\n"
           "  const [attempt, setAttempt] = useState(0);\n"
           "  useEffect(() => {\n"
           "    load((scale) => t(`scale.${scale}`),"
           " i18n.language);\n"
           "  }, [attempt, i18n.language]);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on t."
    assert _biome(tmp_path, [(
        "src/tape.tsx", _HOOK, "warning", 4, message)]) == []


# Check that biome missing t without language dep still fires.
def test_biome_missing_t_without_language_dep_still_fires(tmp_path):
    _write(tmp_path, "src/tape.tsx",
           "export function Tape() {\n"
           "  const { t, i18n } = useTranslation();\n"
           "  useEffect(() => {\n"
           "    load(t(\"tape.heading\"));\n"
           "  }, []);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on t."
    findings = _biome(tmp_path, [(
        "src/tape.tsx", _HOOK, "warning", 3, message)])
    assert len(findings) == 1


# Check that biome missing t prop not i18n still fires.
def test_biome_missing_t_prop_not_i18n_still_fires(tmp_path):
    # `t` here is a prop, not the i18n function: the
    # i18n.language dependency does not cover it.
    _write(tmp_path, "src/tape.tsx",
           "export function Tape({ t }) {\n"
           "  const { i18n } = useTranslation();\n"
           "  useEffect(() => {\n"
           "    load(t(\"tape.heading\"), i18n.language);\n"
           "  }, [i18n.language]);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on t."
    findings = _biome(tmp_path, [(
        "src/tape.tsx", _HOOK, "warning", 3, message)])
    assert len(findings) == 1


# ------------------------------------------- residual 5: aria role

_ARIA = "lint/a11y/useAriaPropsSupportedByRole"


# Check that biome aria bare role passthrough still fires.
def test_biome_aria_bare_role_passthrough_still_fires(tmp_path):
    # role={accessibilityRole} with no evidenced default on a
    # <button> carrying aria-selected: a caller passing
    # "button" renders unsupported aria. Real finding.
    _write(tmp_path, "src/mock.tsx",
           "export function Pressable({ accessibilityRole,"
           " accessibilityState }) {\n"
           "  return (\n"
           "    <button\n"
           "      type=\"button\"\n"
           "      role={accessibilityRole}\n"
           "      aria-selected={accessibilityState?.selected}\n"
           "    />\n"
           "  );\n"
           "}\n")
    message = ("The ARIA attribute 'aria-selected' is not "
               "supported by this element.")
    findings = _biome(tmp_path, [(
        "src/mock.tsx", _ARIA, "warning", 3, message)])
    assert len(findings) == 1


# Expected classification for biome aria dynamic role supporting literal: excluded.
def test_biome_aria_dynamic_role_supporting_literal_dropped(tmp_path):
    _write(tmp_path, "src/mock.tsx",
           "export function View({ accessibilityRole, label }) {\n"
           "  return (\n"
           "    <div role={accessibilityRole ?? \"region\"}\n"
           "         aria-label={label} />\n"
           "  );\n"
           "}\n"
           "export function Text({ accessibilityRole, label }) {\n"
           "  return (\n"
           "    <span\n"
           "      role={accessibilityRole === \"header\""
           " ? \"heading\" : accessibilityRole}\n"
           "      aria-label={label} />\n"
           "  );\n"
           "}\n")
    message = "The ARIA attribute 'aria-label' is not supported."
    assert _biome(tmp_path, [(
        "src/mock.tsx", _ARIA, "warning", 3, message)]) == []
    assert _biome(tmp_path, [(
        "src/mock.tsx", _ARIA, "warning", 9, message)]) == []


# Check that biome aria dynamic role wrong literal still fires.
def test_biome_aria_dynamic_role_wrong_literal_still_fires(tmp_path):
    # The evidenced default role does NOT support the prop.
    _write(tmp_path, "src/mock.tsx",
           "export function Pressable({ accessibilityRole }) {\n"
           "  return (\n"
           "    <button role={accessibilityRole ?? \"button\"}\n"
           "            aria-selected={true} />\n"
           "  );\n"
           "}\n")
    message = ("The ARIA attribute 'aria-selected' is not "
               "supported by this element.")
    findings = _biome(tmp_path, [(
        "src/mock.tsx", _ARIA, "warning", 3, message)])
    assert len(findings) == 1


# Expected classification for biome aria role default param: excluded.
def test_biome_aria_role_default_param_dropped(tmp_path):
    _write(tmp_path, "src/mock.tsx",
           "export function Tab({ role = \"tab\", selected }) {\n"
           "  return (\n"
           "    <div role={role} aria-selected={selected} />\n"
           "  );\n"
           "}\n")
    message = ("The ARIA attribute 'aria-selected' is not "
               "supported by this element.")
    assert _biome(tmp_path, [(
        "src/mock.tsx", _ARIA, "warning", 3, message)]) == []
