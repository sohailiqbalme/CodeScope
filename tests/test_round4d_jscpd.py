# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for audit round 4d jscpd churn.

Every fix is pinned both directions: the target shape must
report at honest severity, and the shapes resolved in rounds
4/4b/4c (scaffold drops, JSX units, frame Low, dense
Mediums, error cluster, theme tokens) must not trade places
with it. Fixtures are synthetic and generic.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_jscpd_error_handler_medium, test_jscpd_inflight_cache_medium. Inputs: root, rel,
# text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_error_handler_medium, test_jscpd_inflight_cache_medium. Inputs: root,
# clones. Returns _jscpd_ends result.
def _jscpd(root, clones):
    """clones: [(first, first_start, second, second_start, lines)]"""
    return _jscpd_ends(root, [
        (first, first_start, first_start + lines - 1,
         second, second_start, second_start + lines - 1)
        for first, first_start, second, second_start, lines
        in clones])


# Preserve each clone span when constructing the synthetic duplication report.
# Called by _jscpd, test_jscpd_submit_then_chain_medium. Inputs: root, clones. Returns normalize
# result.
def _jscpd_ends(root, clones):
    """clones: [(first, first_start, first_end,
    second, second_start, second_end)]"""
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start,
                      "end": first_end},
        "secondFile": {"name": str(root / second),
                       "start": second_start, "end": second_end},
        "lines": first_end - first_start + 1, "tokens": 80,
    } for first, first_start, first_end,
        second, second_start, second_end in clones]})
    return normalizer.normalize("jscpd", raw, root)


# ---------------- item 2: small argument/prop units restored

# Expected classification for jscpd create user arg unit: Low.
def test_jscpd_create_user_arg_unit_kept_low(tmp_path):
    # Identical call arguments carrying real values (a renamed
    # variable, a computed hash) are a small duplicated unit,
    # however declaration-shaped the kwargs lines are.
    # Called by test_jscpd_inflight_cache_medium, test_jscpd_submit_then_chain_medium. Inputs: var,
    # role.
    def side(var, role):
        return (
            "def create(db, clean_name, normalized_email, password):\n"
            f"    {var} = repository.create_user(\n"
            "        db,\n"
            "        name=clean_name,\n"
            "        email=normalized_email,\n"
            "        password_hash=hash_password(password),\n"
            f"        role=\"{role}\",\n"
            "    )\n"
            f"    return {var}.id\n")
    _write(tmp_path, "src/a.py", side("row", "Admin"))
    _write(tmp_path, "src/b.py", side("user_row", "User"))
    findings = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 6)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd flag construction arg unit: Low.
def test_jscpd_flag_construction_arg_unit_kept_low(tmp_path):
    # Called by test_jscpd_inflight_cache_medium, test_jscpd_submit_then_chain_medium. Inputs:
    # cond, field.
    def side(cond, field):
        return (
            "def check(company, parsed, flags):\n"
            f"    if {cond}:\n"
            "        flags.append(\n"
            "            QualityFlag(\n"
            "                code=\"ORPHAN_LINK\",\n"
            "                severity=\"error\",\n"
            f"                field=f\"{field}:{{parsed.id}}\",\n"
            "            )\n"
            "        )\n")
    _write(tmp_path, "src/a.py",
           side("inst.company_id != company.company_id", "instrument"))
    _write(tmp_path, "src/b.py",
           side("company is not None and parsed.company_id"
                " != company.company_id", "statement"))
    findings = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 6)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd error state prop unit: Low.
def test_jscpd_error_state_prop_unit_kept_low(tmp_path):
    # Called by test_jscpd_fetch_effect_frame_still_low, test_jscpd_error_state_prop_unit_kept_low.
    # Inputs: name, key, setter.
    def screen(name, key, setter):
        return (
            f"export function {name}Screen() {{\n"
            "  return error ? (\n"
            "    <ErrorState\n"
            f"      message={{`${{t(\"{key}.error\")}} ${{error"
            ".displayMessage((k) => t(k), i18n.language)}`}\n"
            "      requestId={error.requestId !== \"-\""
            " ? error.requestId : undefined}\n"
            "      retryLabel={t(\"common.retry\")}\n"
            "      onRetry={() => {\n"
            "        setError(null);\n"
            f"        {setter}(null);\n"
            "        setAttempt((count) => count + 1);\n"
            "      }}\n"
            "    />\n"
            "  ) : null;\n"
            "}\n")
    _write(tmp_path, "src/A.tsx", screen("Alpha", "alpha", "setUsers"))
    _write(tmp_path, "src/B.tsx",
           screen("Beta", "beta", "setCompanies"))
    findings = _jscpd(tmp_path, [("src/A.tsx", 4, "src/B.tsx", 4, 6)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd passthrough kwargs tail: excluded.
def test_jscpd_passthrough_kwargs_tail_still_dropped(tmp_path):
    # Same-name passthrough kwargs are call scaffold, not an
    # argument unit: the round-4c drop must not trade back.
    # Called by test_jscpd_passthrough_kwargs_tail_still_dropped. Inputs: name, rule_id,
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
            "    reason = \"; \".join(passed) + \".\"\n")
    _write(tmp_path, "src/a.py", rule("rule_a", "RULE-001", "missing"))
    _write(tmp_path, "src/b.py",
           rule("rule_b", "RULE-002", "not_judged"))
    assert _jscpd(tmp_path, [("src/a.py", 8, "src/b.py", 8, 6)]) == []


# Expected classification for jscpd import utc now: excluded.
def test_jscpd_import_utc_now_still_dropped(tmp_path):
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


# Expected classification for jscpd login cover button: Low.
def test_jscpd_login_cover_button_kept_low(tmp_path):
    # One side carries a style-function prop (5 lines), the
    # other a plain style prop: the shared button JSX is a
    # real unit at Low, not half-identical by span.
    side_a = ("      <Pressable\n"
              "        accessibilityRole=\"button\"\n"
              "        accessibilityLabel={t(\"auth.signIn\")}\n"
              "        accessibilityState={{ disabled: submitting }}\n"
              "        onPress={submit}\n"
              "        disabled={submitting}\n"
              "        style={({ pressed }) => [\n"
              "          styles.button,\n"
              "          pressed ? styles.buttonPressed : null,\n"
              "          submitting ? styles.buttonDisabled : null,\n"
              "        ]}\n"
              "      >\n"
              "        <View style={styles.buttonContent}>\n"
              "          <Icon name=\"user\" />\n"
              "          <Text style={styles.buttonText}>\n"
              "            {submitting ? t(\"auth.pleaseWait\")"
              " : t(\"auth.signIn\")}\n"
              "          </Text>\n"
              "        </View>\n"
              "      </Pressable>\n")
    side_b = ("      <Pressable\n"
              "        accessibilityRole=\"button\"\n"
              "        accessibilityLabel={t(\"auth.signIn\")}\n"
              "        onPress={onGoToLogin}\n"
              "        style={styles.button}\n"
              "      >\n"
              "        <View style={styles.buttonContent}>\n"
              "          <Icon name=\"user\" />\n"
              "          <Text style={styles.buttonText}>"
              "{t(\"auth.signIn\")}</Text>\n"
              "        </View>\n"
              "      </Pressable>\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n  return (\n    <View>\n"
           + side_a + "    </View>\n  );\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n  return (\n    <View>\n"
           + side_b + "    </View>\n  );\n}\n")
    findings = _jscpd_ends(tmp_path, [(
        "src/A.tsx", 4, 22, "src/B.tsx", 4, 14)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd jsx closing only: excluded.
def test_jscpd_jsx_closing_only_still_dropped(tmp_path):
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


# Expected classification for jscpd token field: Low.
def test_jscpd_token_field_still_kept_low(tmp_path):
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
    for name in ("A", "B"):
        _write(tmp_path, f"src/{name}.tsx",
               f"export function {name}() {{\n  return (\n    <form>\n"
               + field + "    </form>\n  );\n}\n")
    findings = _jscpd(tmp_path, [("src/A.tsx", 4, "src/B.tsx", 4, 11)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# ---------------- item 1: many-region frame boilerplate Low

_PILL_ROW = (
    "      {sectors.length > 0 ? (\n"
    "        <div className=\"pill-row\">\n"
    "          <button\n"
    "            type=\"button\"\n"
    "            className=\"pill\"\n"
    "            aria-pressed={sector === null}\n"
    "            onClick={() => setSector(null)}\n"
    "          >\n"
    "            {t(\"companies.allSectors\")}\n"
    "          </button>\n"
    "          {sectors.map((sectorName) => (\n"
    "            <button\n"
    "              key={sectorName}\n"
    "              type=\"button\"\n"
    "              className=\"pill\"\n"
    "              aria-pressed={sector === sectorName}\n"
    "              onClick={() => setSector(sectorName)}\n"
    "            >\n"
    "              {sectorName}\n"
    "            </button>\n"
    "          ))}\n"
    "        </div>\n"
    "      ) : null}\n")


# Called by test_jscpd_pill_row_pair_still_medium, test_jscpd_many_region_jsx_boilerplate_low.
# Inputs: name.
def _pill_screen(name):
    return (f"export function {name}Screen() {{\n  return (\n"
            "    <div>\n" + _PILL_ROW + "    </div>\n  );\n}\n")


# Expected classification for jscpd pill row pair: Medium.
def test_jscpd_pill_row_pair_still_medium(tmp_path):
    _write(tmp_path, "src/A.tsx", _pill_screen("Alpha"))
    _write(tmp_path, "src/B.tsx", _pill_screen("Beta"))
    findings = _jscpd(tmp_path, [("src/A.tsx", 4, "src/B.tsx", 4, 23)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd many region jsx boilerplate: Low.
def test_jscpd_many_region_jsx_boilerplate_low(tmp_path):
    # The same dense JSX unit spread over eight screens is
    # boilerplate reported once at Low, not Medium on the
    # densest pair (the inflated frame cluster shape).
    names = [f"S{i}" for i in range(8)]
    for name in names:
        _write(tmp_path, f"src/{name}.tsx", _pill_screen(name))
    clones = [("src/S0.tsx", 4, f"src/{name}.tsx", 4, 23)
              for name in names[1:]]
    findings = _jscpd(tmp_path, clones)
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# ---------------- item 3: dense substantive Mediums restored

# Expected classification for jscpd market constants effect: Medium.
def test_jscpd_market_constants_effect_medium(tmp_path):
    # Mirrored known-ids data plus state/effect/retry logic,
    # anchored on an import fragment with a docstring between:
    # the string-list entries are duplicated data, not import
    # scaffold, and the unit is honest Medium.
    ids = "".join(f"  \"indicator_{i}\",\n" for i in range(9))
    body = ("const KNOWN_IDS = new Set([\n" + ids + "]);\n"
            "const KNOWN_UNITS = new Set([\"percent\", \"points\"]);\n"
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
            "        if (active) {\n"
            "          setLoading(false);\n"
            "        }\n"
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
    header_a = ("import { useEffect, useState } from \"react\";\n"
                "import { ApiError, getMacro } from \"./client\";\n"
                "import { ErrorState } from \"./states\";\n"
                "\n/**\n * Market overview.\n * Macro is real.\n"
                " * Every other section fails closed.\n */\n\n")
    header_b = ("import { useEffect, useState } from \"react\";\n"
                "import { View } from \"react-native\";\n"
                "import { ApiError, fetchMacro } from \"./api\";\n"
                "import { ScreenTitle } from \"./title\";\n"
                "\n/**\n * Market, mirroring web.\n */\n\n")
    _write(tmp_path, "src/A.tsx", header_a + body)
    _write(tmp_path, "src/B.tsx", header_b + body)
    findings = _jscpd_ends(tmp_path, [(
        "src/A.tsx", 3, 3 + len((header_a + body).splitlines()) - 3,
        "src/B.tsx", 4, 4 + len((header_b + body).splitlines()) - 4)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd fetch effect frame: Low.
def test_jscpd_fetch_effect_frame_still_low(tmp_path):
    # Called by test_jscpd_fetch_effect_frame_still_low, test_jscpd_error_state_prop_unit_kept_low.
    # Inputs: name, fetch, setter.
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
    _write(tmp_path, "src/A.tsx", screen("Alpha", "listAlpha", "setItems"))
    _write(tmp_path, "src/B.tsx", screen("Beta", "listBeta", "setItems"))
    _write(tmp_path, "src/C.tsx", screen("Gamma", "listGamma", "setItems"))
    findings = _jscpd(tmp_path, [
        ("src/A.tsx", 5, "src/B.tsx", 5, 28),
        ("src/A.tsx", 5, "src/C.tsx", 5, 28)])
    assert findings, "frame cluster should still report"
    assert all(f.severity == "Low" for f in findings), findings


# Expected classification for jscpd unavailable branch: Medium.
def test_jscpd_unavailable_branch_medium(tmp_path):
    body = ("            if indicator is None:\n"
            "                unavailable.append(\n"
            "                    MacroUnavailable(\n"
            "                        id=indicator_id,\n"
            "                        source=SOURCE_NAME,\n"
            "                        reason_code=reason_code,\n"
            "                    )\n"
            "                )\n"
            "            else:\n"
            "                indicators.append(indicator)\n"
            "        return MacroSnapshot(\n"
            "            indicators=indicators,"
            " unavailable=unavailable, retrieved_at=retrieved_at\n"
            "        )\n")
    _write(tmp_path, "src/a.py",
           "class AlphaSource:\n    def load(self):\n" + body)
    _write(tmp_path, "src/b.py",
           "class BetaSource:\n    def load(self):\n" + body)
    findings = _jscpd(tmp_path, [("src/a.py", 3, "src/b.py", 3, 13)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd error handler: Medium.
def test_jscpd_error_handler_medium(tmp_path):
    body = ("  const handleError = (err: unknown) => {\n"
            "    setStatusMessage(\"\");\n"
            "    if (err instanceof ApiError) {\n"
            "      // Lockout wording comes from the backend.\n"
            "      setErrorMessage(err.displayMessage("
            "(key: string) => t(key), i18n.language));\n"
            "      setRequestId(err.requestId !== \"-\""
            " ? err.requestId : \"\");\n"
            "      return;\n"
            "    }\n"
            "    setErrorMessage(t(\"auth.genericError\"));\n"
            "    setRequestId(\"\");\n"
            "  };\n")
    _write(tmp_path, "src/A.tsx",
           "export function A() {\n" + body + "  return null;\n}\n")
    _write(tmp_path, "src/B.tsx",
           "export function B() {\n" + body + "  return null;\n}\n")
    findings = _jscpd(tmp_path, [("src/A.tsx", 2, "src/B.tsx", 2, 11)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd request helper: Low.
def test_jscpd_request_helper_still_low(tmp_path):
    body = ("async function requestJson<T>(path: string,"
            " init: RequestInit): Promise<T> {\n"
            "  let response: Response;\n"
            "  try {\n"
            "    response = await fetch(`${API_BASE_URL}${path}`, {\n"
            "      ...init,\n"
            "      credentials: \"include\",\n"
            "      headers: {\n"
            "        \"Content-Type\": \"application/json\",\n"
            "        ...(init.headers ?? {}),\n"
            "      },\n"
            "      signal: AbortSignal.timeout(30_000),\n"
            "    });\n"
            "  } catch {\n"
            "    throw new ApiError(NETWORK_ERROR, 0);\n"
            "  }\n"
            "  const body = (await parseJsonBody(response))"
            " as T | ApiErrorShape;\n"
            "  if (!response.ok) {\n"
            "    throw new ApiError(body as ApiErrorShape,"
            " response.status);\n"
            "  }\n"
            "  return body as T;\n"
            "}\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 13)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Low"


# Expected classification for jscpd simple wrappers: Low.
def test_jscpd_simple_wrappers_still_low(tmp_path):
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


# Expected classification for jscpd inflight cache: Medium.
def test_jscpd_inflight_cache_medium(tmp_path):
    # The arrow-IIFE body is code, not a declaration
    # continuation: the in-flight cache logic is Medium.
    # Called by test_jscpd_inflight_cache_medium, test_jscpd_submit_then_chain_medium. Inputs:
    # name.
    def side(name):
        return (
            "let macroInflight: Promise<MacroData> | null = null;\n"
            "\n"
            f"export function {name}(): Promise<MacroData> {{\n"
            "  if (macroInflight) return macroInflight;\n"
            "  const promise = (async (): Promise<MacroData> => {\n"
            "    const res = await requestJson<unknown>(\n"
            "      \"/api/v1/acquisition/macro\",\n"
            "      { method: \"GET\" },\n"
            "      { retry: false },\n"
            "    );\n"
            "    try {\n"
            "      return parseMacroPayload(res);\n"
            "    } catch {\n"
            "      throw new ApiError(UNREADABLE_RESPONSE, 200);\n"
            "    }\n"
            "  })();\n"
            "  macroInflight = promise;\n"
            "  const forget = () => {\n"
            "    if (macroInflight === promise) macroInflight = null;\n"
            "  };\n"
            "  promise.then(forget, forget);\n"
            "  return promise;\n"
            "}\n")
    _write(tmp_path, "src/a.ts", side("getMacro"))
    _write(tmp_path, "src/b.ts", side("fetchMacro"))
    findings = _jscpd(tmp_path, [("src/a.ts", 3, "src/b.ts", 3, 21)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd submit then chain: Medium.
def test_jscpd_submit_then_chain_medium(tmp_path):
    # ``void askQuestion(id, {`` is a call, not a bare
    # signature: its then-chain body is copied logic.
    # Called by test_jscpd_inflight_cache_medium, test_jscpd_submit_then_chain_medium. Inputs:
    # speak, extra.
    def side(speak, extra):
        return (
            "export function Screen() {\n"
            "  const submit = () => {\n"
            "    const text = question.trim();\n"
            "    if (text === \"\" || asking) return;\n"
            "    setAsking(true);\n"
            "    setAskError(null);\n"
            "    setAnswer(null);\n"
            + extra +
            "    void askQuestion(company.company_id, {\n"
            "      question: text,\n"
            "      language: i18n.language === \"ur\" ? \"ur\" : \"en\",\n"
            f"      speakAnswer: {speak},\n"
            "    }).then(\n"
            "      (data) => {\n"
            "        setAnswer(data);\n"
            "        setAsking(false);\n"
            "        void fetchHistory().then(\n"
            "          (entries) =>\n"
            "            setHistory(entries.filter("
            "(entry) => entry.company_id === company.company_id)),\n"
            "          () => undefined,\n"
            "        );\n"
            "      },\n"
            "      (err: unknown) => {\n"
            "        if (err instanceof ApiError) setAskError(err);\n"
            "        setAsking(false);\n"
            "      },\n"
            "    );\n"
            "  };\n"
            "  return null;\n"
            "}\n")
    _write(tmp_path, "src/A.tsx", side("false", ""))
    _write(tmp_path, "src/B.tsx",
           side("true", "    setTranscript(null);\n"))
    findings = _jscpd_ends(tmp_path, [(
        "src/A.tsx", 2, 27, "src/B.tsx", 2, 28)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Expected classification for jscpd bare signature interface: excluded.
def test_jscpd_bare_signature_interface_still_dropped(tmp_path):
    _write(tmp_path, "src/IListener.cs",
           "interface IListener\n{\n    void OnFailed(\n"
           "        object sender,\n        FailureKind kind,\n"
           "        string message,\n        Exception? error);\n}\n")
    _write(tmp_path, "src/Listener.cs",
           "class Listener\n{\n    public void OnFailed(\n"
           "        object sender,\n        FailureKind kind,\n"
           "        string message,\n        Exception? error)\n"
           "    {\n        Log(message);\n    }\n}\n")
    assert _jscpd_ends(tmp_path, [(
        "src/IListener.cs", 3, 7, "src/Listener.cs", 3, 7)]) == []


# Expected classification for jscpd go import block: excluded.
def test_jscpd_go_import_block_still_dropped(tmp_path):
    body = ("package main\n\nimport (\n"
            "    \"bytes\"\n    \"fmt\"\n    \"os\"\n)\n\n"
            "func main() { fmt.Println(bytes.MinRead, os.Args) }\n")
    _write(tmp_path, "src/a.go", body)
    _write(tmp_path, "src/b.go", body.replace("main", "other", 1))
    assert _jscpd(tmp_path, [("src/a.go", 3, "src/b.go", 3, 5)]) == []


# ---------------- item 4: containment, re-anchor, surfaces

# Called by test_jscpd_contained_distinct_text_kept, test_jscpd_contained_same_text_still_deduped.
# Inputs: tag, count. Returns join result.
def _block(tag, count):
    return "".join(f"value = {tag}_{i}(value)\n"
                   for i in range(count))


# Check that jscpd contained distinct text kept.
def test_jscpd_contained_distinct_text_kept(tmp_path):
    # A clone inside a larger cluster's spans whose duplicated
    # text is not part of that cluster's text is its own
    # duplication (the submit handler inside a style cluster).
    alpha_head = _block("alpha", 12)
    alpha_tail = "".join(f"value = alpha_{i}(value)\n"
                         for i in range(20, 32))
    submit = _block("submit", 8)
    for name in ("a", "b", "c", "d"):
        _write(tmp_path, f"src/{name}.py",
               alpha_head + submit + alpha_tail)
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/a.py", 21, 32, "src/b.py", 21, 32),
        ("src/b.py", 1, 12, "src/c.py", 1, 12),
        ("src/b.py", 21, 32, "src/c.py", 21, 32),
        ("src/b.py", 1, 12, "src/d.py", 1, 12),
        ("src/b.py", 21, 32, "src/d.py", 21, 32),
        ("src/a.py", 13, 20, "src/c.py", 13, 20),
        ("src/a.py", 13, 20, "src/d.py", 13, 20),
    ])
    assert len(findings) == 2, findings
    submit_finding = next(f for f in findings if f.line == 13)
    assert "src/c.py (line 13)" in submit_finding.message
    assert "src/d.py (line 13)" in submit_finding.message


# Check that jscpd contained same text still deduped.
def test_jscpd_contained_same_text_still_deduped(tmp_path):
    # The same span shape, but the contained clone's text is
    # already part of the parent cluster's duplicated text:
    # it dedups instead of double-reporting.
    alpha_head = _block("alpha", 12)
    alpha_tail = "".join(f"value = alpha_{i}(value)\n"
                         for i in range(20, 32))
    fragment = _block("alpha", 8)
    for name in ("a", "b", "c", "d"):
        _write(tmp_path, f"src/{name}.py",
               alpha_head + fragment + alpha_tail)
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/a.py", 21, 32, "src/b.py", 21, 32),
        ("src/b.py", 1, 12, "src/c.py", 1, 12),
        ("src/b.py", 21, 32, "src/c.py", 21, 32),
        ("src/b.py", 1, 12, "src/d.py", 1, 12),
        ("src/b.py", 21, 32, "src/d.py", 21, 32),
        ("src/a.py", 13, 20, "src/c.py", 13, 20),
        ("src/a.py", 13, 20, "src/d.py", 13, 20),
    ])
    assert len(findings) == 1, findings


# Called by test_jscpd_stylesheet_pair_medium_reanchored.
def _style_body():
    entries = "".join(
        f"      prop{i}: palette.tone{i},\n" for i in range(8))
    return ("function makeStyles(palette, fonts) {\n"
            "  return StyleSheet.create({\n"
            "    backButton: {\n" + entries + "    },\n"
            "    button: {\n" + entries + "    },\n"
            "    input: {\n" + entries + "    },\n"
            "    label: {\n" + entries + "    },\n"
            "  });\n"
            "}\n")


# Check that jscpd stylesheet pair medium reanchored.
def test_jscpd_stylesheet_pair_medium_reanchored(tmp_path):
    # A verbatim StyleSheet pair clustered with a small
    # style-entry fragment from another file anchors at the
    # verbatim pair, Medium, without claiming the fragment
    # file holds the whole block.
    body = _style_body()
    lines = body.splitlines()
    button_start = next(
        i + 1 for i, line in enumerate(lines)
        if line.strip() == "button: {")
    fragment = "\n".join(
        lines[button_start - 1:button_start + 9]) + "\n"
    _write(tmp_path, "src/aaa.tsx",
           "export function Aaa() {\n"
           "  const styles = StyleSheet.create({\n"
           + fragment + "  });\n  return null;\n}\n")
    _write(tmp_path, "src/assistant.tsx", body)
    _write(tmp_path, "src/voice.tsx", body)
    findings = _jscpd(tmp_path, [
        ("src/aaa.tsx", 3, "src/assistant.tsx", button_start, 10),
        ("src/assistant.tsx", 1, "src/voice.tsx", 1, len(lines)),
    ])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
    assert findings[0].file == "src/assistant.tsx"
    assert findings[0].line == 1
    assert "src/voice.tsx (line 1)" in findings[0].message
    assert "aaa" not in findings[0].message


# Expected classification for jscpd large token surface: Medium.
def test_jscpd_large_token_surface_still_medium(tmp_path):
    fields = "".join(f"  token_{i}: string;\n" for i in range(14))
    entries = "".join(
        f"  token_{i}: \"#00000{i % 10}\",\n" for i in range(14))
    body = ("export interface Palette {\n" + fields + "}\n"
            "const lightPalette: Palette = {\n" + entries + "};\n"
            "registerPalette(lightPalette);\n"
            "applyPalette(lightPalette);\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 34)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# Check that jscpd error class cluster still low once.
def test_jscpd_error_class_cluster_still_low_once(tmp_path):
    # Called by test_jscpd_error_class_cluster_still_low_once. Inputs: name, label.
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


# Expected classification for jscpd dense error class: Medium.
def test_jscpd_dense_error_class_still_medium(tmp_path):
    body = (
        "export interface ApiErrorShape {\n"
        "  error?: string;\n"
        "  message: string;\n"
        "  message_ur?: string;\n"
        "  request_id?: string;\n"
        "}\n"
        "export class ApiError extends Error {\n"
        "  readonly code: string;\n"
        "  readonly messageUr: string;\n"
        "  readonly requestId: string;\n"
        "  readonly status: number;\n"
        "  constructor(payload: ApiErrorShape, status: number) {\n"
        "    super(payload.message);\n"
        "    this.code = payload.error ?? \"unknown_error\";\n"
        "    this.messageUr = payload.message_ur ?? payload.message;\n"
        "    this.requestId = payload.request_id ?? \"-\";\n"
        "    this.status = status;\n"
        "  }\n"
        "  localizedMessage(language: string | undefined): string {\n"
        "    return language === \"ur\" && this.messageUr"
        " ? this.messageUr : this.message;\n"
        "  }\n"
        "}\n")
    _write(tmp_path, "src/a.ts", body)
    _write(tmp_path, "src/b.ts", body)
    findings = _jscpd(tmp_path, [("src/a.ts", 1, "src/b.ts", 1, 22)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
