# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4c final residuals.

Both directions for every fix: the false/inflated shape must
drop or stay Low, the true shape must still fire at honest
severity. Fixtures are synthetic and generic.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_jscpd_api_wrappers_low, test_biome_missing_dep_prop_still_fires. Inputs: root,
# rel, text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_missing_dep_prop_still_fires,
# test_biome_missing_dep_multiline_import_stable_dropped. Inputs: root, diags. Returns normalize
# result.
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


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_api_wrappers_low, test_jscpd_small_logic_clone_still_kept. Inputs: root,
# clones. Returns normalize result.
def _jscpd(root, clones):
    """clones: [(first, first_start, second, second_start, lines)]"""
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start,
                      "end": first_start + lines - 1},
        "secondFile": {"name": str(root / second),
                       "start": second_start,
                       "end": second_start + lines - 1},
        "lines": lines, "tokens": 80,
    } for first, first_start, second, second_start, lines in clones]})
    return normalizer.normalize("jscpd", raw, root)


_HOOK = "lint/correctness/useExhaustiveDependencies"
_MSG = "This hook does not specify its dependency on loadHistory."


# ---------------- residual 1: exhaustive deps, multi-line import

# Expected classification for biome missing dep multiline import stable: excluded.
def test_biome_missing_dep_multiline_import_stable_dropped(tmp_path):
    # The captured names arrive via a multi-line named import
    # (plus useState setters); the single-line import pattern
    # missed them and the finding survived round 4b.
    _write(tmp_path, "src/screen.tsx",
           "import { useEffect, useState } from \"react\";\n"
           "import {\n"
           "  ApiError,\n"
           "  getAssistantHistory,\n"
           "  type HistoryEntry,\n"
           "} from \"../../api/client\";\n"
           "export function Screen({ ticker }) {\n"
           "  const [history, setHistory] ="
           " useState<HistoryEntry[] | null>(null);\n"
           "  const [loading, setLoading] = useState(false);\n"
           "  const [error, setError] ="
           " useState<ApiError | null>(null);\n"
           "  const loadHistory = (showLoading: boolean) => {\n"
           "    if (showLoading) setLoading(true);\n"
           "    setError(null);\n"
           "    void getAssistantHistory().then(\n"
           "      (loaded) => {\n"
           "        setHistory(loaded);\n"
           "        if (showLoading) setLoading(false);\n"
           "      },\n"
           "      (err: unknown) => {\n"
           "        if (err instanceof ApiError) setError(err);\n"
           "        if (showLoading) setLoading(false);\n"
           "      },\n"
           "    );\n"
           "  };\n"
           "  useEffect(() => {\n"
           "    if (ticker !== null) loadHistory(true);\n"
           "  }, [ticker]);\n"
           "  return null;\n"
           "}\n")
    assert _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 25, _MSG)]) == []


# Check that biome missing dep multiline import state still fires.
def test_biome_missing_dep_multiline_import_state_still_fires(tmp_path):
    # Same multi-line import, but the function also captures a
    # state value: it can go stale and must still fire.
    _write(tmp_path, "src/screen.tsx",
           "import {\n"
           "  getAssistantHistory,\n"
           "} from \"../../api/client\";\n"
           "export function Screen() {\n"
           "  const [history, setHistory] = useState(null);\n"
           "  const loadHistory = () => {\n"
           "    void getAssistantHistory(history).then(setHistory);\n"
           "  };\n"
           "  useEffect(() => { loadHistory(); }, []);\n"
           "  return null;\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 9, _MSG)])
    assert len(findings) == 1


# Check that biome missing dep prop still fires.
def test_biome_missing_dep_prop_still_fires(tmp_path):
    # A genuine missing prop dependency is not a local
    # function at all and keeps firing.
    _write(tmp_path, "src/screen.tsx",
           "export function Screen({ ticker }) {\n"
           "  useEffect(() => { load(ticker); }, []);\n"
           "  return null;\n"
           "}\n")
    message = "This hook does not specify its dependency on ticker."
    findings = _biome(tmp_path, [(
        "src/screen.tsx", _HOOK, "warning", 2, message)])
    assert len(findings) == 1


# ---------------- residual 2: scaffold fragments

# Expected classification for jscpd kwargs tail plus join fragment: excluded.
def test_jscpd_kwargs_tail_plus_join_fragment_dropped(tmp_path):
    # Call tail (kwargs + close) plus one shared join line,
    # then the sides diverge: scaffold fragment, not a
    # mirrored API (kwargs are not signature lines).
    # Called by test_jscpd_kwargs_tail_plus_join_fragment_dropped. Inputs: name, rule_id,
    # missing_name.
    def rule(name, rule_id, missing_name):
        return (
            f"def {name}(inputs, passed, {missing_name}, source,"
            " filing_or_field, evidence_inputs):\n"
            "    return build_finding(\n"
            f"        rule_id=\"{rule_id}\",\n"
            "        inputs=inputs,\n"
            "        triggered=False,\n"
            "        reason=reason,\n"
            "        evidence_inputs=evidence_inputs,\n"
            f"        formula=TEXT[\"{rule_id}\"],\n"
            "        source=source,\n"
            "        filing_or_field=filing_or_field,\n"
            "    )\n"
            "    reason = \"; \".join(passed) + \".\"\n"
            f"    if {missing_name}:\n"
            f"        reason += \" Not judged: \" + \"; \".join"
            f"({missing_name}) + \".\"\n")
    _write(tmp_path, "src/a.py", rule("rule_a", "RULE-001", "missing"))
    _write(tmp_path, "src/b.py",
           rule("rule_b", "RULE-002", "not_judged"))
    assert _jscpd(tmp_path, [("src/a.py", 8, "src/b.py", 8, 6)]) == []


# Expected classification for jscpd import utc now many regions: excluded.
def test_jscpd_import_utc_now_many_regions_dropped(tmp_path):
    # Import + signature + one trivial return repeated in
    # many model files is scaffold however often it repeats.
    body = ("from sqlalchemy.orm import Mapped, mapped_column\n"
            "\n"
            "from app.core.db import Base\n"
            "\n\n"
            "def _utc_now() -> datetime:\n"
            "    return datetime.now(UTC)\n")
    clones = []
    names = ["a", "b", "c", "d"]
    for name in names:
        _write(tmp_path, f"src/{name}.py", body)
    for i in range(len(names) - 1):
        clones.append((f"src/{names[i]}.py", 1,
                       f"src/{names[i + 1]}.py", 1, 7))
    assert _jscpd(tmp_path, clones) == []


# Expected classification for jscpd error class many regions: Low.
def test_jscpd_error_class_many_regions_kept_low(tmp_path):
    # The boilerplate unit with >=2 identical executable
    # lines still reports once at Low (boundary vs above).
    # Called by test_jscpd_error_class_many_regions_kept_low. Inputs: name, label.
    def error_file(name, label):
        return (
            f"class {name}(Exception):\n"
            f'    """{label} domain error."""\n'
            "\n"
            "    def __init__(self, code: str,"
            " status_code: int) -> None:\n"
            "        super().__init__(code)\n"
            "        self.code = code\n"
            "        self.status_code = status_code\n")
    clones = []
    names = ["Alpha", "Beta", "Gamma", "Delta"]
    for name in names:
        _write(tmp_path, f"src/{name.lower()}.py",
               error_file(f"{name}Error", name))
    for i in range(len(names) - 1):
        clones.append((f"src/{names[i].lower()}.py", 4,
                       f"src/{names[i + 1].lower()}.py", 4, 4))
    findings = _jscpd(tmp_path, clones)
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Check that jscpd small logic clone still kept.
def test_jscpd_small_logic_clone_still_kept(tmp_path):
    body = "    total = compute(value)\n    return total + 1\n"
    _write(tmp_path, "src/a.py", "def a(value):\n" + body)
    _write(tmp_path, "src/b.py", "def b(value):\n" + body)
    findings = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 3)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# ---------------- residual 4: true JSX / config units kept

# Expected classification for jscpd pure jsx token field: Low.
def test_jscpd_pure_jsx_token_field_kept_low(tmp_path):
    # Pure-JSX form field: no code line present at all, but a
    # real duplicated UI unit.
    field = ("      <label>\n"
             "        {t(\"auth.token\")}\n"
             "        <input\n"
             "          type=\"text\"\n"
             "          name=\"token\"\n"
             "          autoComplete=\"one-time-code\"\n"
             "          value={token}\n"
             "          onChange={(e) => setToken(e.target.value)}\n"
             "          required\n"
             "        />\n"
             "      </label>\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n  return (\n    <form>\n"
           + field + "    </form>\n  );\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n  return (\n    <form>\n"
           + field + "    </form>\n  );\n}\n")
    findings = _jscpd(tmp_path, [("src/A.tsx", 4, "src/B.tsx", 4, 11)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd jsx button closing heavy: Low.
def test_jscpd_jsx_button_closing_heavy_kept_low(tmp_path):
    # Button unit whose clone span is mostly closing frame
    # after the shared opening/content lines.
    side_a = ("      <Pressable\n"
              "        accessibilityRole=\"button\"\n"
              "        accessibilityLabel={t(\"auth.signIn\")}\n"
              "        onPress={submit}\n"
              "        style={styles.button}\n"
              "      >\n"
              "        <View style={styles.buttonContent}>\n"
              "          <Icon name=\"user\" />\n"
              "          <Text style={styles.buttonText}>\n"
              "            {t(\"auth.signIn\")}\n"
              "          </Text>\n"
              "        </View>\n"
              "      </Pressable>\n")
    side_b = side_a.replace("onPress={submit}", "onPress={onGo}")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n  return (\n    <View>\n"
           + side_a + "    </View>\n  );\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n  return (\n    <View>\n"
           + side_b + "    </View>\n  );\n}\n")
    findings = _jscpd(tmp_path, [("src/A.tsx", 8, "src/B.tsx", 8, 9)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd jsx closing tags only fragment: excluded.
def test_jscpd_jsx_closing_tags_only_fragment_dropped(tmp_path):
    # Scaffold JSX fragment: closing tags and braces only.
    tail = ("          </Text>\n"
            "        </View>\n"
            "      </Pressable>\n"
            "    </View>\n"
            "  );\n"
            "}\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n  return (\n    <View>\n"
           "      <Text>{t(\"a.heading\")}</Text>\n" + tail)
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n  return (\n    <View>\n"
           "      <Text>{t(\"b.heading\")}</Text>\n" + tail)
    assert _jscpd(tmp_path, [("src/A.tsx", 5, "src/B.tsx", 5, 6)]) == []


# Expected classification for jscpd retry button after props comment: Low.
def test_jscpd_retry_button_after_props_comment_kept_low(tmp_path):
    # A /** ... */ comment inside the props type must not
    # desync the classifier into reading the rest of the
    # file as comment (the retry-button clone vanished).
    # Called by test_jscpd_retry_button_after_props_comment_kept_low. Inputs: name, extra.
    def card(name, extra):
        return (
            f"export function {name}({{\n"
            "  heading,\n"
            "  onRetry,\n"
            "  retryFocusKey,\n"
            "}: {\n"
            "  heading: string;\n"
            "  onRetry?: () => void;\n"
            "  /** Key of the region this retry reloads. Only\n"
            "   * pass onRetry when retrying can change this.\n"
            "   * section with no source gets no button. */\n"
            "  retryFocusKey?: string;\n"
            "}) {\n"
            "  return (\n"
            "    <section>\n"
            + extra +
            "      <button\n"
            "        type=\"button\"\n"
            "        onClick={() => {\n"
            "          onRetry();\n"
            "          if (retryFocusKey)"
            " focusAfterRetry(retryFocusKey);\n"
            "        }}\n"
            "      >\n"
            "        {t(\"common.retry\")}\n"
            "      </button>\n"
            "    </section>\n"
            "  );\n"
            "}\n")
    _write(tmp_path, "src/A.tsx", card("AlphaCard", ""))
    _write(tmp_path, "src/B.tsx",
           card("BetaCard", "      <p>{heading}</p>\n"))
    findings = _jscpd(tmp_path, [("src/A.tsx", 15, "src/B.tsx", 16, 10)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd stylesheet button config: Low.
def test_jscpd_stylesheet_button_config_kept_low(tmp_path):
    # Duplicated StyleSheet button style across screens: a
    # config/data surface unit, Low at this size.
    styles = ("  const styles = StyleSheet.create({\n"
              "    button: {\n"
              "      alignItems: \"center\",\n"
              "      backgroundColor: palette.accentButtonBg,\n"
              "      borderRadius: 999,\n"
              "      justifyContent: \"center\",\n"
              "      marginTop: 16,\n"
              "      minHeight: 44,\n"
              "      paddingHorizontal: 20,\n"
              "    },\n"
              "    buttonText: { color: palette.accentButtonText,"
              " fontSize: 16, fontWeight: \"600\" },\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n" + styles
           + "    empty: { color: palette.textMuted },\n  });\n"
           "  return null;\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n" + styles
           + "    note: { color: palette.textMuted },\n  });\n"
           "  return null;\n}\n")
    _write(tmp_path, "src/C.tsx",
           "export function C() {\n" + styles
           + "    hint: { color: palette.textMuted },\n  });\n"
           "  return null;\n}\n")
    findings = _jscpd(tmp_path, [
        ("src/A.tsx", 2, "src/B.tsx", 2, 11),
        ("src/A.tsx", 2, "src/C.tsx", 2, 11)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# ---------------- residual 5: large declaration surface

# Called by test_jscpd_large_token_surface_medium_with_few_code,
# test_jscpd_large_surface_many_code_lines_not_declaration_medium. Inputs: code_lines.
def _token_surface(code_lines):
    fields = "".join(f"  token_{i}: string;\n" for i in range(14))
    entries = "".join(
        f"  token_{i}: \"#00000{i % 10}\",\n" for i in range(14))
    return ("export interface Palette {\n" + fields + "}\n"
            "const lightPalette: Palette = {\n" + entries + "};\n"
            + code_lines)


# Check that jscpd large token surface medium with few code.
def test_jscpd_large_token_surface_medium_with_few_code(tmp_path):
    # ~30 identical declaration/config lines with two
    # code-shaped lines: honest Medium duplication surface.
    body = _token_surface(
        "registerPalette(lightPalette);\n"
        "applyPalette(lightPalette);\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 34)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd large surface many code lines not declaration: Medium.
def test_jscpd_large_surface_many_code_lines_not_declaration_medium(
        tmp_path):
    # Boundary: code beyond a small fraction of the surface
    # is not a declaration surface; with only a few code
    # lines it stays Low.
    body = _token_surface(
        "registerPalette(lightPalette);\n"
        "applyPalette(lightPalette);\n"
        "auditPalette(lightPalette);\n"
        "syncPalette(lightPalette);\n"
        "tracePalette(lightPalette);\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 37)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd small type surface: excluded.
def test_jscpd_small_type_surface_still_dropped(tmp_path):
    fields = "".join(f"  field_{i}: string;\n" for i in range(12))
    _write(tmp_path, "src/a.ts",
           "export type Alpha = {\n" + fields + "};\n")
    _write(tmp_path, "src/b.ts",
           "export type Beta = {\n" + fields + "};\n")
    assert _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 14)]) == []


# Expected classification for jscpd large stylesheet surface: Medium.
def test_jscpd_large_stylesheet_surface_medium(tmp_path):
    # A verbatim makeStyles StyleSheet block (~40 identical
    # config lines) is a large declaration surface: Medium,
    # unlike the single-button style above at Low.
    entries = "".join(
        f"      prop{i}: palette.tone{i},\n" for i in range(8))
    body = ("function makeStyles(palette, fonts) {\n"
            "  return StyleSheet.create({\n"
            "    backButton: {\n" + entries + "    },\n"
            "    button: {\n" + entries + "    },\n"
            "    input: {\n" + entries + "    },\n"
            "    label: {\n" + entries + "    },\n"
            "  });\n"
            "}\n")
    _write(tmp_path, "src/A.tsx", body)
    _write(tmp_path, "src/B.tsx", body)
    findings = _jscpd(tmp_path, [("src/A.tsx", 1, "src/B.tsx", 1, 42)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# ---------------- residuals 3/6: severity calibration

# Expected classification for jscpd fetch effect frame cluster: Low.
def test_jscpd_fetch_effect_frame_cluster_low(tmp_path):
    # The fetch-effect frame (retry handler + active-flag
    # effect) shared across screens with different fetches
    # is Low, not Medium on frame lines.
    # Called by test_jscpd_fetch_effect_frame_cluster_low. Inputs: name, fetch, setter.
    def screen(name, fetch, setter):
        return (
            f"export function {name}Screen() {{\n"
            "  const [items, setItems] = useState(null);\n"
            "  const [error, setError] = useState(null);\n"
            "  const [loading, setLoading] = useState(true);\n"
            "  const [attempt, setAttempt] = useState(0);\n"
            "  const handleRetry = () => {\n"
            "    setLoading(true);\n"
            "    setError(null);\n"
            "    setAttempt((count) => count + 1);\n"
            "  };\n"
            "  useEffect(() => {\n"
            "    let active = true;\n"
            "    void (async () => {\n"
            "      try {\n"
            f"        const loaded = await {fetch}();\n"
            f"        if (active) {setter}(loaded);\n"
            "      } catch (err) {\n"
            "        if (active) {\n"
            "          setError(\n"
            "            err instanceof ApiError ? err"
            " : new ApiError({ code: \"not_available\","
            " message: \"\" }, 0),\n"
            "          );\n"
            "        }\n"
            "      } finally {\n"
            "        if (active) setLoading(false);\n"
            "      }\n"
            "    })();\n"
            "    return () => {\n"
            "      active = false;\n"
            "    };\n"
            "  }, [attempt]);\n"
            "  return null;\n"
            "}\n")
    _write(tmp_path, "src/A.tsx",
           screen("Alpha", "listAlpha", "setItems"))
    _write(tmp_path, "src/B.tsx",
           screen("Beta", "listBeta", "setItems"))
    _write(tmp_path, "src/C.tsx",
           screen("Gamma", "listGamma", "setItems"))
    findings = _jscpd(tmp_path, [
        ("src/A.tsx", 5, "src/B.tsx", 5, 28),
        ("src/A.tsx", 5, "src/C.tsx", 5, 28)])
    assert findings, "frame cluster should still report"
    assert all(f.severity == "Low" for f in findings), findings


# Expected classification for jscpd API wrappers: Low.
def test_jscpd_api_wrappers_low(tmp_path):
    # Mirrored simple API wrappers (signature + request +
    # bare member return) are Low, not a dense Medium unit.
    body = ("export async function loginAccount(input: {\n"
            "  email: string;\n"
            "  password: string;\n"
            "}): Promise<UserProfile> {\n"
            "  const res = await requestJson<{ user: UserProfile }>"
            "(\"/api/v1/auth/login\", {\n"
            "    method: \"POST\",\n"
            "    body: JSON.stringify(input),\n"
            "  });\n"
            "  return res.user;\n"
            "}\n"
            "export async function logoutAccount()"
            ": Promise<AuthMessage> {\n"
            "  return requestJson<AuthMessage>"
            "(\"/api/v1/auth/logout\", {\n"
            "    method: \"POST\",\n"
            "  });\n"
            "}\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 15)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd mirrored constants and effect: Medium.
def test_jscpd_mirrored_constants_and_effect_medium(tmp_path):
    # Identical known-id data plus state/effect/retry logic
    # mirrored across apps is honest Medium duplication.
    ids = "".join(f"  \"indicator_{i}\",\n" for i in range(9))
    body = ("const KNOWN_IDS = new Set([\n" + ids + "]);\n"
            "export function MarketScreen() {\n"
            "  const [macro, setMacro] = useState(null);\n"
            "  const [error, setError] = useState(null);\n"
            "  const [loading, setLoading] = useState(true);\n"
            "  const [attempt, setAttempt] = useState(0);\n"
            "  useEffect(() => {\n"
            "    let active = true;\n"
            "    void (async () => {\n"
            "      try {\n"
            "        const loaded = await getMacro();\n"
            "        if (active) {\n"
            "          setMacro(loaded);\n"
            "          setError(null);\n"
            "        }\n"
            "      } catch (err) {\n"
            "        if (active && err instanceof ApiError) {\n"
            "          setMacro(null);\n"
            "          setError(err);\n"
            "        }\n"
            "      } finally {\n"
            "        if (active) setLoading(false);\n"
            "      }\n"
            "    })();\n"
            "    return () => {\n"
            "      active = false;\n"
            "    };\n"
            "  }, [attempt]);\n"
            "  const retry = () => {\n"
            "    setLoading(true);\n"
            "    setError(null);\n"
            "    setAttempt((count) => count + 1);\n"
            "  };\n"
            "  return null;\n"
            "}\n")
    _write(tmp_path, "src/A.tsx", body)
    _write(tmp_path, "src/B.tsx", body)
    findings = _jscpd(tmp_path, [("src/A.tsx", 1, "src/B.tsx", 1, 47)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
