# Pytest regression coverage for normalizer. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Regression tests for the Medium/Low audit round 2, stream A
(external tools: jscpd, Lizard, Biome, Semgrep, dedup, path/label
truthfulness).

Every fix is pinned in BOTH directions: the false / wrong-severity
shape must drop or cap as designed, and the true production shape
MUST still fire at full severity. Fixtures are synthetic and
generic — no repo/file/identifier from the audited projects.
"""
import json

from codescope import normalizer


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by _method_pair, test_lizard_severity_scale. Inputs: root, rel, text. Returns path. Writes
# files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_correctness_bug_stays_medium, test_biome_chained_export_idiom_dropped.
# Inputs: root, rel, category, severity, line, message. Returns normalize result.
def _biome(root, rel, category, severity="error", line=1, message=None):
    raw = json.dumps({"diagnostics": [{
        "severity": severity,
        "message": message or f"{category} finding",
        "category": category,
        "location": {"path": str(root / rel),
                     "start": {"line": line, "column": 1},
                     "end": {"line": line, "column": 2}},
    }]})
    return normalizer.normalize("biome", raw, root)


# Called by test_leading_dot_paths_preserved, test_semgrep_sandbox_context_capped. Inputs: root,
# rel, check_id, severity, line. Returns normalize result.
def _semgrep(root, rel, check_id, severity="WARNING", line=1):
    raw = json.dumps({"results": [{
        "check_id": check_id,
        "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": severity, "message": f"{check_id} hit"},
    }]})
    return normalizer.normalize("semgrep", raw, root)


# Called by test_semgrep_insecure_http_rules_dedupe_to_one. Inputs: root, items. Returns normalize
# result.
def _semgrep_many(root, items):
    raw = json.dumps({"results": [{
        "check_id": check_id, "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": severity, "message": f"{check_id} hit"},
    } for rel, check_id, severity, line in items]})
    return normalizer.normalize("semgrep", raw, root)


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_small_clone_is_low, test_jscpd_overlapping_fragments_merge. Inputs: root,
# clones. Returns normalize result.
def _jscpd(root, clones):
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start},
        "secondFile": {"name": str(root / second), "start": second_start},
        "lines": lines, "tokens": 50,
    } for first, first_start, second, second_start, lines in clones]})
    return normalizer.normalize("jscpd", raw, root)


# Called by test_lizard_severity_scale, test_lizard_example_context_capped. Inputs: root, rel, ccn,
# func, line. Returns normalize result.
def _lizard(root, rel, ccn, func="work", line=1):
    csv_text = (
        f"40,{ccn},200,1,40,"
        f'"{func}@{line}-{line + 39}@{root / rel}",'
        f'"{root / rel}","{func}","{func} x",{line},{line + 39}\n')
    return normalizer.normalize("lizard", csv_text, root)


_LOGIC = "".join(f"    total = total + step_{i}(value)\n"
                 for i in range(12))
_LOGIC_B = "".join(f"    total = total + step_{i}(value)\n"
                   for i in range(12))


# ---------------------------------------------------------------- jscpd

# Expected classification for jscpd substantial logic clone stays: Medium.
def test_jscpd_substantial_logic_clone_stays_medium(tmp_path):
    _write(tmp_path, "src/a.py", "def a(value):\n    total = 0\n"
           + _LOGIC + "    return total\n")
    _write(tmp_path, "src/b.py", "def b(value):\n    total = 0\n"
           + _LOGIC_B + "    return total\n")
    findings = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 13)])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert "src/b.py" in findings[0].message


# Expected classification for jscpd small clone is: Low.
def test_jscpd_small_clone_is_low(tmp_path):
    body = "    x = compute(value)\n    y = x + 1\n    return y\n"
    _write(tmp_path, "src/a.py", "def a(value):\n" + body)
    _write(tmp_path, "src/b.py", "def b(value):\n" + body)
    findings = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 3)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Expected classification for jscpd comment import only clone: excluded.
def test_jscpd_comment_import_only_clone_dropped(tmp_path):
    header = ("/**\n * Shared documentation.\n * @author Someone\n */\n"
              "import java.util.List;\nimport java.util.Map;\n\n")
    _write(tmp_path, "src/A.java", header + "public class A {}\n")
    _write(tmp_path, "src/B.java", header + "public class B {}\n")
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 6)])
    assert findings == []


# Expected classification for jscpd docstring signature parity is: Low.
def test_jscpd_docstring_signature_parity_is_low(tmp_path):
    body = ('def render(self, name: str,\n'
            '           mode: str,\n'
            '           strict: bool) -> str:\n'
            '    """Render the thing.\n\n'
            '    :param name: the name\n'
            '    :param mode: the mode\n'
            '    """\n'
            '    return self._render(name)\n')
    _write(tmp_path, "src/a.py", "class A:\n    " + body.replace(
        "\n", "\n    "))
    _write(tmp_path, "src/b.py", "class B:\n    " + body.replace(
        "\n", "\n    "))
    findings = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 9)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Check that jscpd pairwise clone class collapses to one.
def test_jscpd_pairwise_clone_class_collapses_to_one(tmp_path):
    boiler = "".join(f"app.use(middleware_{i});\n" for i in range(6))
    for name in ("one", "two", "three", "four"):
        _write(tmp_path, f"examples/{name}/index.js", boiler)
    clones = [("examples/one/index.js", 1, f"examples/{other}/index.js",
               1, 6) for other in ("two", "three", "four")]
    findings = _jscpd(tmp_path, clones)
    assert len(findings) == 1
    assert findings[0].severity == "Low"  # example context cap
    assert "example-context" in findings[0].message
    assert "examples/two/index.js" in findings[0].message
    assert "examples/three/index.js" in findings[0].message


# Check that jscpd overlapping fragments merge.
def test_jscpd_overlapping_fragments_merge(tmp_path):
    _write(tmp_path, "src/a.py", "def a(value):\n    total = 0\n"
           + _LOGIC + "    return total\n")
    _write(tmp_path, "src/b.py", "def b(value):\n    total = 0\n"
           + _LOGIC_B + "    return total\n")
    # One duplicated method reported as two overlapping fragments.
    findings = _jscpd(tmp_path, [
        ("src/a.py", 2, "src/b.py", 2, 8),
        ("src/a.py", 6, "src/b.py", 6, 8),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Expected classification for jscpd benchmark context capped: Low.
def test_jscpd_benchmark_context_capped_low(tmp_path):
    _write(tmp_path, "metrics/AlphaBenchmark.java",
           "public class AlphaBenchmark {\n"
           + "".join(f"    int step{i}() {{ return {i}; }}\n"
                     for i in range(12)) + "}\n")
    _write(tmp_path, "metrics/BetaBenchmark.java",
           "public class BetaBenchmark {\n"
           + "".join(f"    int step{i}() {{ return {i}; }}\n"
                     for i in range(12)) + "}\n")
    findings = _jscpd(tmp_path, [("metrics/AlphaBenchmark.java", 2,
                                  "metrics/BetaBenchmark.java", 2, 12)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    assert "example-context" in findings[0].message


# Check that jscpd production clone not capped by example copy.
def test_jscpd_production_clone_not_capped_by_example_copy(tmp_path):
    _write(tmp_path, "src/a.py", "def a(value):\n    total = 0\n"
           + _LOGIC + "    return total\n")
    _write(tmp_path, "examples/demo.py", "def b(value):\n    total = 0\n"
           + _LOGIC_B + "    return total\n")
    findings = _jscpd(tmp_path, [("examples/demo.py", 2, "src/a.py", 2, 13)])
    assert len(findings) == 1
    assert findings[0].file == "src/a.py"
    assert findings[0].severity == "Medium"


# ---------------------------------------------------------------- Lizard

# Check that lizard severity scale.
def test_lizard_severity_scale(tmp_path):
    _write(tmp_path, "src/work.py", "def work():\n    pass\n")
    for ccn, expected in ((16, "Low"), (19, "Low"), (20, "Medium"),
                          (53, "Medium")):
        findings = _lizard(tmp_path, "src/work.py", ccn)
        assert len(findings) == 1, ccn
        assert findings[0].severity == expected, ccn


# Check that lizard test context capped and labelled.
def test_lizard_test_context_capped_and_labelled(tmp_path):
    _write(tmp_path, "tests/test_work.py", "def test_work():\n    pass\n")
    findings = _lizard(tmp_path, "tests/test_work.py", 49)
    assert findings[0].severity == "Low"
    assert "test-context" in findings[0].message


# Check that lizard example context capped.
def test_lizard_example_context_capped(tmp_path):
    _write(tmp_path, "examples/boot.js", "function boot() {}\n")
    findings = _lizard(tmp_path, "examples/boot.js", 30)
    assert findings[0].severity == "Low"
    assert "example-context" in findings[0].message


# Check that lizard go test helper package capped.
def test_lizard_go_test_helper_package_capped(tmp_path):
    _write(tmp_path, "testhelper/helper.go",
           'package testhelper\n\nimport "testing"\n\n'
           "func Helper(t *testing.T) {}\n")
    findings = _lizard(tmp_path, "testhelper/helper.go", 22)
    assert findings[0].severity == "Low"
    assert "test-context" in findings[0].message
    # Production Go without the testing import keeps Medium.
    _write(tmp_path, "server.go", "package main\n\nfunc serve() {}\n")
    findings = _lizard(tmp_path, "server.go", 22, func="serve")
    assert findings[0].severity == "Medium"


# ---------------------------------------------------------------- Biome

# Check that biome style rules are low in production.
def test_biome_style_rules_are_low_in_production(tmp_path):
    _write(tmp_path, "lib/util.js", "var x = a && a.b;\n")
    for category in ("lint/complexity/useOptionalChain",
                     "lint/complexity/useArrowFunction",
                     "lint/complexity/noArguments",
                     "lint/complexity/noThisInStatic",
                     "lint/suspicious/noGlobalIsFinite",
                     "lint/suspicious/noGlobalIsNan",
                     "lint/complexity/useRegexLiterals",
                     "lint/suspicious/noDocumentCookie",
                     "lint/correctness/noUnusedFunctionParameters",
                     "lint/suspicious/noThenProperty"):
        findings = _biome(tmp_path, "lib/util.js", category)
        assert len(findings) == 1, category
        assert findings[0].severity == "Low", category


# Expected classification for biome correctness bug stays: Medium.
def test_biome_correctness_bug_stays_medium(tmp_path):
    _write(tmp_path, "lib/util.js", "if (x = y) { run(); }\n")
    findings = _biome(tmp_path, "lib/util.js",
                      "lint/suspicious/noAssignInCondition")
    assert findings[0].severity == "Medium"


# Expected classification for biome explicit any declaration file low impl: Medium.
def test_biome_explicit_any_declaration_file_low_impl_medium(tmp_path):
    _write(tmp_path, "index.d.ts", "export declare function f(x: any): any;\n")
    findings = _biome(tmp_path, "index.d.ts",
                      "lint/suspicious/noExplicitAny")
    assert findings[0].severity == "Low"
    _write(tmp_path, "src/app.ts", "export function f(x: any) { return x; }\n")
    findings = _biome(tmp_path, "src/app.ts",
                      "lint/suspicious/noExplicitAny")
    assert findings[0].severity == "Medium"
    _write(tmp_path, "index.d.cts", "type R<T = {}> = T;\n")
    findings = _biome(tmp_path, "index.d.cts",
                      "lint/complexity/noBannedTypes")
    assert findings[0].severity == "Low"


# Expected classification for biome unused catch binding low unused var: Medium.
def test_biome_unused_catch_binding_low_unused_var_medium(tmp_path):
    _write(tmp_path, "lib/a.js",
           "try { run(); } catch (e) { fallback(); }\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/correctness/noUnusedVariables")
    assert findings[0].severity == "Low"
    _write(tmp_path, "lib/b.js", "var unusedThing = compute();\n")
    findings = _biome(tmp_path, "lib/b.js",
                      "lint/correctness/noUnusedVariables")
    assert findings[0].severity == "Medium"


# Expected classification for biome use strict commonjs dropped esm: Low.
def test_biome_use_strict_commonjs_dropped_esm_kept_low(tmp_path):
    _write(tmp_path, "package.json", '{"name": "x"}\n')
    _write(tmp_path, "lib/a.js",
           "'use strict';\nvar fs = require('fs');\n"
           "module.exports = fs;\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/suspicious/noRedundantUseStrict")
    assert findings == []
    _write(tmp_path, "lib/b.mjs", "'use strict';\nexport const x = 1;\n")
    findings = _biome(tmp_path, "lib/b.mjs",
                      "lint/suspicious/noRedundantUseStrict")
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    _write(tmp_path, "esm/package.json", '{"type": "module"}\n')
    _write(tmp_path, "esm/c.js", "'use strict';\nconsole.log(1);\n")
    findings = _biome(tmp_path, "esm/c.js",
                      "lint/suspicious/noRedundantUseStrict")
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Expected classification for biome prototype builtins safe form: excluded.
def test_biome_prototype_builtins_safe_form_dropped(tmp_path):
    _write(tmp_path, "lib/a.js",
           "if (Object.prototype.hasOwnProperty.call(obj, 'k')) {}\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/suspicious/noPrototypeBuiltins")
    assert findings == []
    _write(tmp_path, "lib/b.js", "if (obj.hasOwnProperty('k')) {}\n")
    findings = _biome(tmp_path, "lib/b.js",
                      "lint/suspicious/noPrototypeBuiltins")
    assert len(findings) == 1


# Check that biome shadow prototype member dropped global kept.
def test_biome_shadow_prototype_member_dropped_global_kept(tmp_path):
    _write(tmp_path, "lib/a.js",
           "const { propertyIsEnumerable } = Object.prototype;\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/suspicious/noShadowRestrictedNames",
                      message="Do not shadow `propertyIsEnumerable`.")
    assert findings == []
    _write(tmp_path, "lib/b.js", "function f(escape) { return escape; }\n")
    findings = _biome(tmp_path, "lib/b.js",
                      "lint/suspicious/noShadowRestrictedNames",
                      message="Do not shadow `escape`.")
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Expected classification for biome chained export idiom: excluded.
def test_biome_chained_export_idiom_dropped(tmp_path):
    _write(tmp_path, "lib/a.js", "var app = module.exports = create();\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/suspicious/noAssignInExpressions")
    assert findings == []
    _write(tmp_path, "lib/b.js", "while (item = next()) { use(item); }\n")
    findings = _biome(tmp_path, "lib/b.js",
                      "lint/suspicious/noAssignInExpressions")
    assert len(findings) == 1


# Expected classification for biome var redeclaration scope bug: excluded.
def test_biome_var_redeclaration_scope_bug_dropped(tmp_path):
    _write(tmp_path, "lib/a.js",
           "function parse(str) {\n"
           "  var colon = str.indexOf(':');\n"
           "  var index = colon === -1 ? str.length : colon;\n"
           "  var colon = str.indexOf(':', index);\n"
           "  return index + colon;\n}\n")
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/correctness/noUnusedVariables", line=2,
                      message="This variable colon is unused.")
    assert findings == []
    findings = _biome(tmp_path, "lib/a.js",
                      "lint/correctness/noInvalidUseBeforeDeclaration",
                      line=3, message="colon used before declaration.")
    assert findings == []
    # A genuine TDZ use of a let binding still fires.
    _write(tmp_path, "lib/b.js", "console.log(value);\nlet value = 1;\n")
    findings = _biome(tmp_path, "lib/b.js",
                      "lint/correctness/noInvalidUseBeforeDeclaration",
                      line=1)
    assert len(findings) == 1


# Check that biome duplicate enum alias dropped unexplained kept.
def test_biome_duplicate_enum_alias_dropped_unexplained_kept(tmp_path):
    _write(tmp_path, "index.d.ts",
           "declare enum Code {\n"
           "  PayloadTooLarge = 413,\n"
           "  // Deprecated alias of PayloadTooLarge.\n"
           "  ContentTooLarge = 413,\n}\n")
    findings = _biome(tmp_path, "index.d.ts",
                      "lint/suspicious/noDuplicateEnumValues", line=4)
    assert findings == []
    _write(tmp_path, "src/codes.ts",
           "enum Code {\n  Alpha = 1,\n  Beta = 1,\n}\n")
    findings = _biome(tmp_path, "src/codes.ts",
                      "lint/suspicious/noDuplicateEnumValues", line=3)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# ---------------------------------------------------------------- Semgrep

# Check that semgrep insecure http rules dedupe to one.
def test_semgrep_insecure_http_rules_dedupe_to_one(tmp_path):
    _write(tmp_path, "src/client.js",
           "fetch('http://api.corp.local/items');\n")
    findings = _semgrep_many(tmp_path, [
        ("src/client.js",
         "typescript.react.security.react-insecure-request."
         "react-insecure-request", "WARNING", 1),
        ("src/client.js",
         "problem-based-packs.insecure-transport.js-node."
         "rest-http-client-support.rest-http-client-support",
         "WARNING", 1),
    ])
    assert len(findings) == 1
    assert findings[0].rule_id == "insecure-http-request"
    assert findings[0].severity == "Medium"


# Check that semgrep sandbox context capped.
def test_semgrep_sandbox_context_capped(tmp_path):
    _write(tmp_path, "sandbox/page.html",
           '<link rel="stylesheet" href="https://cdn.example.org/x.css">\n')
    findings = _semgrep(
        tmp_path, "sandbox/page.html",
        "html.security.audit.missing-integrity.missing-integrity")
    assert findings[0].severity == "Low"
    assert "example-context" in findings[0].message


# Expected classification for semgrep cooldown rules are: Low.
def test_semgrep_cooldown_rules_are_low(tmp_path):
    _write(tmp_path, ".github/dependabot.yml", "version: 2\nupdates: []\n")
    findings = _semgrep(
        tmp_path, ".github/dependabot.yml",
        "package_managers.dependabot.dependabot-missing-cooldown."
        "dependabot-missing-cooldown")
    assert findings[0].severity == "Low"
    assert findings[0].file == ".github/dependabot.yml"


# Expected classification for semgrep cookie flags from config: excluded.
def test_semgrep_cookie_flags_from_config_dropped(tmp_path):
    _write(tmp_path, "middleware/csrf.go",
           "package middleware\n\nfunc setCookie(c Config) {\n"
           "\tcookie := new(http.Cookie)\n"
           "\tcookie.Name = \"csrf\"\n"
           "\tcookie.Secure = c.CookieSecure\n"
           "\tcookie.HttpOnly = c.CookieHTTPOnly\n}\n")
    for rule in ("go.lang.security.audit.net.cookie-missing-httponly."
                 "cookie-missing-httponly",
                 "go.lang.security.audit.net.cookie-missing-secure."
                 "cookie-missing-secure"):
        findings = _semgrep(tmp_path, "middleware/csrf.go", rule, line=4)
        assert findings == [], rule


# Check that semgrep cookie genuinely missing flags still fires.
def test_semgrep_cookie_genuinely_missing_flags_still_fires(tmp_path):
    _write(tmp_path, "handler.go",
           "package main\n\nfunc handler(w http.ResponseWriter) {\n"
           "\thttp.SetCookie(w, &http.Cookie{Name: \"session\", "
           "Value: token})\n}\n")
    findings = _semgrep(
        tmp_path, "handler.go",
        "go.lang.security.audit.net.cookie-missing-secure."
        "cookie-missing-secure", line=4)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Expected classification for semgrep request cookie: excluded.
def test_semgrep_request_cookie_dropped(tmp_path):
    _write(tmp_path, "handler_test.go",
           "package main\n\nfunc TestX(req *http.Request) {\n"
           "\treq.AddCookie(&http.Cookie{Name: \"k\", Value: \"v\"})\n}\n")
    findings = _semgrep(
        tmp_path, "handler_test.go",
        "go.lang.security.audit.net.cookie-missing-httponly."
        "cookie-missing-httponly", line=4)
    assert findings == []


# Expected classification for semgrep express cookie library defaults: excluded.
def test_semgrep_express_cookie_library_defaults_dropped(tmp_path):
    _write(tmp_path, "app.js",
           "app.use(session({ secret: process.env.SECRET }));\n")
    base = ("javascript.express.security.audit.express-cookie-settings."
            "express-cookie-session-")
    for tail in ("no-domain", "no-expires", "no-httponly", "no-path"):
        findings = _semgrep(tmp_path, "app.js", base + tail)
        assert findings == [], tail
    # Secure is NOT a safe default in express-session: still fires.
    findings = _semgrep(tmp_path, "app.js", base + "no-secure")
    assert len(findings) == 1
    # Explicit httpOnly:false keeps the httponly finding.
    _write(tmp_path, "weak.js",
           "app.use(session({ cookie: { httpOnly: false } }));\n")
    findings = _semgrep(tmp_path, "weak.js", base + "no-httponly")
    assert len(findings) == 1


# Expected classification for semgrep direct response write escaped: excluded.
def test_semgrep_direct_response_write_escaped_dropped(tmp_path):
    rule = ("javascript.express.security.audit.xss."
            "direct-response-write.direct-response-write")
    _write(tmp_path, "routes.js",
           "res.send('user ' + escapeHtml(req.params.id));\n"
           "res.send(req.params.id);\n"
           "res.json({ user: req.params.id });\n")
    assert _semgrep(tmp_path, "routes.js", rule, line=1) == []
    findings = _semgrep(tmp_path, "routes.js", rule, line=2)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert _semgrep(tmp_path, "routes.js", rule, line=3) == []


# Expected classification for semgrep path traversal safe shapes: excluded.
def test_semgrep_path_traversal_safe_shapes_dropped(tmp_path):
    rule = ("javascript.lang.security.audit.path-traversal."
            "path-join-resolve-traversal.path-join-resolve-traversal")
    _write(tmp_path, "server.js",
           "const fs = require('fs');\n"
           "for (const file of fs.readdirSync(root)) {\n"
           "  const stat = fs.statSync(path.join(root, file));\n"
           "}\n"
           "fs.writeFileSync(path.join(tempRoot, 'index.ts'), source);\n"
           "const resolved = path.resolve(path.join(base, name));\n"
           "if (!resolved.startsWith(base)) { throw new Error('x'); }\n"
           "sendFile(path.join(root, req.params.file));\n")
    assert _semgrep(tmp_path, "server.js", rule, line=3) == []
    assert _semgrep(tmp_path, "server.js", rule, line=5) == []
    assert _semgrep(tmp_path, "server.js", rule, line=6) == []
    findings = _semgrep(tmp_path, "server.js", rule, line=8)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Expected classification for semgrep bypass tls assertion only: excluded.
def test_semgrep_bypass_tls_assertion_only_dropped(tmp_path):
    rule = ("problem-based-packs.insecure-transport.js-node."
            "bypass-tls-verification.bypass-tls-verification")
    _write(tmp_path, "client.test.js",
           "expect(response.options).to.deep.equal({\n"
           "  rejectUnauthorized: false,\n});\n")
    assert _semgrep(tmp_path, "client.test.js", rule, line=1) == []
    _write(tmp_path, "client.js",
           "const agent = new https.Agent({ rejectUnauthorized: false });\n")
    findings = _semgrep(tmp_path, "client.js", rule, line=1)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Check that semgrep math rand nosec honoured.
def test_semgrep_math_rand_nosec_honoured(tmp_path):
    rule = "go.lang.security.audit.crypto.math_random.math-random-used"
    _write(tmp_path, "proxy.go",
           'package main\n\nimport "math/rand"\n\n'
           "func pick(n int) int {\n"
           "\treturn rand.Intn(n) // #nosec G404 load balancing\n}\n")
    assert _semgrep(tmp_path, "proxy.go", rule, line=3) == []
    _write(tmp_path, "token.go",
           'package main\n\nimport "math/rand"\n\n'
           "func token() int { return rand.Int() }\n")
    findings = _semgrep(tmp_path, "token.go", rule, line=3)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Check that semgrep http agent is not a server.
def test_semgrep_http_agent_is_not_a_server(tmp_path):
    rule = ("problem-based-packs.insecure-transport.js-node."
            "using-http-server.using-http-server")
    _write(tmp_path, "client.js",
           "agent = new http.Agent({ keepAlive: true });\n"
           "const server = http.createServer(handler);\n")
    assert _semgrep(tmp_path, "client.js", rule, line=1) == []
    assert len(_semgrep(tmp_path, "client.js", rule, line=2)) == 1


# Expected classification for semgrep formatstring literal first arg: excluded.
def test_semgrep_formatstring_literal_first_arg_dropped(tmp_path):
    rule = "javascript.lang.security.audit.unsafe-formatstring." \
           "unsafe-formatstring"
    _write(tmp_path, "server.js",
           "console.log('[' + new Date() + ']', req.method, pathname);\n"
           "console.log(req.query.message);\n")
    assert _semgrep(tmp_path, "server.js", rule, line=1) == []
    assert len(_semgrep(tmp_path, "server.js", rule, line=2)) == 1


# Check that semgrep sha1 non security role capped.
def test_semgrep_sha1_non_security_role_capped(tmp_path):
    rule = ("python.lang.security.insecure-hash-algorithms."
            "insecure-hash-algorithm-sha1")
    _write(tmp_path, "auth.py",
           "def client_nonce(server_nonce):\n"
           "    # Digest-auth cnonce: no collision resistance needed\n"
           "    return hashlib.sha1(server_nonce).hexdigest()[:16]\n")
    findings = _semgrep(tmp_path, "auth.py", rule, line=3)
    assert findings[0].severity == "Low"
    _write(tmp_path, "users.py",
           "def store_password(password):\n"
           "    return hashlib.sha1(password.encode()).hexdigest()\n")
    findings = _semgrep(tmp_path, "users.py", rule, line=2)
    assert findings[0].severity == "Medium"


# Check that semgrep exec of developer file capped eval input kept.
def test_semgrep_exec_of_developer_file_capped_eval_input_kept(tmp_path):
    _write(tmp_path, "config.py",
           "def from_pyfile(filename):\n"
           "    exec(compile(open(filename).read(), filename, 'exec'), d)\n")
    findings = _semgrep(
        tmp_path, "config.py",
        "python.lang.security.audit.exec-detected.exec-detected", line=2)
    assert findings[0].severity == "Low"
    _write(tmp_path, "view.py",
           "def view(request):\n    return eval(request.args['expr'])\n")
    findings = _semgrep(
        tmp_path, "view.py",
        "python.lang.security.audit.eval-detected.eval-detected", line=2)
    assert findings[0].severity == "Medium"


# Check that semgrep bidi escaped form dropped raw kept.
def test_semgrep_bidi_escaped_form_dropped_raw_kept(tmp_path):
    rule = "generic.unicode.security.bidi.contains-bidirectional-characters"
    _write(tmp_path, "tests/vectors.json",
           '{"input": "https://example.org/\\u202e path"}\n')
    assert _semgrep(tmp_path, "tests/vectors.json", rule, line=1) == []
    _write(tmp_path, "src/label.py", 'label = "safe\u202e text"\n')
    findings = _semgrep(tmp_path, "src/label.py", rule, line=1)
    assert len(findings) == 1


# Expected classification for semgrep dangerous globals literal setattr: excluded.
def test_semgrep_dangerous_globals_literal_setattr_dropped(tmp_path):
    rule = "python.lang.security.dangerous-globals-use.dangerous-globals-use"
    _write(tmp_path, "pkg/__init__.py",
           "for name in __all__:\n"
           "    setattr(locals()[name], '__module__', 'pkg')\n")
    assert _semgrep(tmp_path, "pkg/__init__.py", rule, line=2) == []
    _write(tmp_path, "app.py",
           "def view(request):\n"
           "    globals()[request.args['name']] = request.args['value']\n")
    findings = _semgrep(tmp_path, "app.py", rule, line=2)
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# ------------------------------------------------------- path / labels

# Check that leading dot paths preserved.
def test_leading_dot_paths_preserved(tmp_path):
    _write(tmp_path, ".github/workflows/ci.yml", "name: ci\n")
    findings = _semgrep(
        tmp_path, ".github/workflows/ci.yml",
        "yaml.github-actions.security.run-shell-injection."
        "run-shell-injection")
    assert findings[0].file == ".github/workflows/ci.yml"
    # Relative tool output with a leading dot segment too.
    raw = json.dumps({"results": [{
        "check_id": "package_managers.npm.npm-missing-minimum-release-age."
                    "npm-missing-minimum-release-age",
        "path": ".npmrc", "start": {"line": 1, "col": 1},
        "extra": {"severity": "WARNING", "message": "cooldown"},
    }]})
    findings = normalizer.normalize("semgrep", raw, tmp_path)
    assert findings[0].file == ".npmrc"
    assert findings[0].severity == "Low"  # cooldown hardening


# Check that OSV label states actual ceiling.
def test_osv_label_states_actual_ceiling(tmp_path):
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "x"\ndependencies = []\n\n'
           '[dependency-groups]\ndev = ["widget==1.0"]\n')
    _write(tmp_path, "uv.lock",
           'version = 1\n\n[[package]]\nname = "x"\nsource = { editable = "." }\n'
           '[package.dev-dependencies]\ndev = [{ name = "widget" }]\n\n'
           '[[package]]\nname = "widget"\nversion = "1.0"\n')
    raw = json.dumps({"results": [{
        "source": {"path": str(tmp_path / "uv.lock")},
        "packages": [{
            "package": {"name": "widget", "version": "1.0"},
            "vulnerabilities": [{"id": "CVE-0000-0001",
                                 "summary": "widget flaw"}],
            "groups": [{"ids": ["CVE-0000-0001"],
                        "max_severity": "2.0"}],
        }],
    }]})
    findings = normalizer.normalize("osv", raw, tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == "Low"  # advisory below dev cap
    assert "severity capped at Medium" not in findings[0].message
    assert "severity ceiling Medium" in findings[0].message


# ------------------------------------------- stream D re-verification

# Called by test_requirements_unrecognised_header_resets_scope,
# test_osv_trivy_same_advisory_dedups_despite_native_severity. Inputs: root, manifest, pkg,
# version, advisory, max_severity. Returns normalize result.
def _osv_vuln(root, manifest, pkg, version, advisory="CVE-2024-0001",
              max_severity="5.0"):
    raw = json.dumps({"results": [{
        "source": {"path": str(root / manifest), "type": "lockfile"},
        "packages": [{
            "package": {"name": pkg, "version": version,
                        "ecosystem": "PyPI"},
            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"],
                        "aliases": [advisory],
                        "max_severity": max_severity}],
            "vulnerabilities": [{
                "id": "GHSA-aaaa-bbbb-cccc", "aliases": [advisory],
                "summary": f"{pkg} flaw",
            }],
        }],
    }]})
    return normalizer.normalize("osv", raw, root)


# Called by test_osv_trivy_same_advisory_dedups_despite_native_severity. Inputs: root, manifest,
# pkg, version, advisory, severity. Returns normalize result.
def _trivy_vuln(root, manifest, pkg, version, advisory="CVE-2024-0001",
                severity="LOW"):
    raw = json.dumps({"Results": [{
        "Target": manifest,
        "Vulnerabilities": [{
            "VulnerabilityID": advisory, "PkgName": pkg,
            "InstalledVersion": version, "FixedVersion": "2.0.0",
            "Severity": severity, "Title": f"{pkg} flaw",
        }],
    }]})
    return normalizer.normalize("trivy", raw, root)


# Run the case in a disposable directory to isolate filesystem state.
def test_osv_trivy_same_advisory_dedups_despite_native_severity(tmp_path):
    """Dedup identity is advisory+package+version+manifest: OSV
    rating the advisory above the scope cap and Trivy rating it
    Low must not produce two findings via label wording."""
    from codescope.models import dedup_findings
    _write(tmp_path, "requirements.txt",
           "# Tests\nwidget==1.0.0\n")
    osv = _osv_vuln(tmp_path, "requirements.txt", "widget", "1.0.0",
                    max_severity="5.0")       # Medium native, cap Low
    trivy = _trivy_vuln(tmp_path, "requirements.txt", "widget", "1.0.0",
                        severity="LOW")       # Low native, ceiling Low
    assert osv[0].message == trivy[0].message
    assert "severity ceiling Low" in osv[0].message
    merged = dedup_findings(osv + trivy)
    assert len(merged) == 1
    assert merged[0].severity == "Low"
    # A different advisory for the same package is NOT a duplicate.
    other = _trivy_vuln(tmp_path, "requirements.txt", "widget", "1.0.0",
                        advisory="CVE-2024-0002", severity="LOW")
    assert len(dedup_findings(osv + other)) == 2


# Run the case in a disposable directory to isolate filesystem state.
def test_requirements_unrecognised_header_resets_scope(tmp_path):
    """'# Packaging' after '# Documentation' must not inherit
    docs scope; a long explanatory note under a header keeps it."""
    _write(tmp_path, "requirements.txt",
           "# Documentation\n"
           "# These versions are pinned because the theme breaks "
           "otherwise.\n"
           "docs-lib==1.0.0\n"
           "\n# Packaging\n"
           "build-tool==1.0.0\n"
           "\n# Tests\n"
           "test-lib==1.0.0\n")
    docs = _osv_vuln(tmp_path, "requirements.txt", "docs-lib", "1.0.0",
                     max_severity="9.8")
    assert docs[0].severity == "Low"
    assert "docs-only" in docs[0].message
    build = _osv_vuln(tmp_path, "requirements.txt", "build-tool", "1.0.0",
                      max_severity="9.8")
    assert build[0].severity == "Critical"  # runtime: no inherited cap
    assert "docs-only" not in build[0].message
    test = _osv_vuln(tmp_path, "requirements.txt", "test-lib", "1.0.0",
                     max_severity="9.8")
    assert test[0].severity == "Low"
    assert "test-only" in test[0].message


# Expected classification for jscpd import block reaching class line: excluded.
def test_jscpd_import_block_reaching_class_line_dropped(tmp_path):
    imports = ("import java.util.Calendar;\nimport java.util.Date;\n"
               "import java.util.Locale;\nimport java.util.TimeZone;\n\n")
    _write(tmp_path, "src/A.java",
           imports + "public final class A {}\n")
    _write(tmp_path, "src/B.java",
           imports + "/**\n * Utility.\n */\npublic final class B {}\n")
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 6)])
    assert findings == []


# Expected classification for jscpd javadoc mandated signature differing body: excluded.
def test_jscpd_javadoc_mandated_signature_differing_body_dropped(tmp_path):
    head = ("   * deprecated note.\n   */\n  @Deprecated\n  @Override\n"
            "  public char getThing() {\n")
    _write(tmp_path, "src/A.java",
           head + "    return delegate.getThing();\n  }\n")
    _write(tmp_path, "src/B.java",
           head + "    String s = getText();\n    return s.charAt(0);\n"
           "  }\n")
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 6)])
    assert findings == []
    # Same Javadoc+signature shape with the SAME body line is a
    # real mirrored-API clone and stays Low.
    _write(tmp_path, "src/C.java",
           head + "    return delegate.getThing();\n  }\n")
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/C.java", 1, 6)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Check that jscpd small idiom clone with identical logic kept.
def test_jscpd_small_idiom_clone_with_identical_logic_kept(tmp_path):
    body = ("    }\n\n    @Override\n"
            "    public void write(Out out, T value) {\n"
            "      delegate.write(out, value);\n    }\n")
    _write(tmp_path, "src/A.java", body)
    _write(tmp_path, "src/B.java", body)
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 6)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Check that jscpd tiling fragments of one copy merge.
def test_jscpd_tiling_fragments_of_one_copy_merge(tmp_path):
    logic = "".join(f"    value = step_{i}(value)\n" for i in range(20))
    _write(tmp_path, "src/a.py", logic)
    _write(tmp_path, "src/b.py", logic)
    # Fragments separated by a 3-line gap on both sides tile one
    # copied block (type-adapted lines break the token match).
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/b.py", 1, 6),
        ("src/a.py", 10, "src/b.py", 10, 6),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    # Same anchor gap but counterpart far away: two distinct
    # clones, both kept.
    _write(tmp_path, "src/c.py", logic + logic)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/c.py", 1, 6),
        ("src/a.py", 10, "src/c.py", 30, 6),
    ])
    assert len(findings) == 2


# Check that jscpd straddling fragment absorbed without inflation.
def test_jscpd_straddling_fragment_absorbed_without_inflation(tmp_path):
    logic = "".join(f"    value = step_{i}(value)\n" for i in range(40))
    _write(tmp_path, "src/a.py", logic)
    _write(tmp_path, "src/b.py", logic)
    # Primary 8-line clone; a 6-line fragment overlaps its anchor
    # edge by 2 lines but its counterpart is elsewhere. One
    # finding, measured on the primary only.
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/b.py", 1, 8),
        ("src/a.py", 7, "src/b.py", 30, 6),
    ])
    assert len(findings) == 1
    assert "(8 lines)" in findings[0].message
    assert "line 30" not in findings[0].message


# Check that jscpd location list deduped and no self reference.
def test_jscpd_location_list_deduped_and_no_self_reference(tmp_path):
    boiler = "".join(f"app.use(middleware_{i});\n" for i in range(8))
    for name in ("one", "two", "three"):
        _write(tmp_path, f"examples/{name}/index.js", boiler)
    findings = _jscpd(tmp_path, [
        ("examples/one/index.js", 1, "examples/two/index.js", 1, 8),
        ("examples/one/index.js", 1, "examples/two/index.js", 1, 6),
        ("examples/one/index.js", 1, "examples/three/index.js", 1, 8),
        ("examples/one/index.js", 3, "examples/two/index.js", 3, 6),
    ])
    assert len(findings) == 1
    message = findings[0].message
    assert message.count("examples/two/index.js (line 1)") == 1
    assert "examples/one/index.js" not in message
    assert "examples/three/index.js (line 1)" in message


# Expected classification for jscpd trivial token clone: excluded.
def test_jscpd_trivial_token_clone_dropped(tmp_path):
    # Token-shape coincidence between unrelated code: no identical
    # logic line, one identical type-alias declaration at a
    # shifted offset, no aligned identical line. Not duplication.
    _write(tmp_path, "src/a.py",
           "    return scale(seconds=value)\n\n\n"
           "Item = TypeVar(\"Item\", bound=Callable[..., Any])\n\n\n"
           "# A note about the wrapper below.\n")
    _write(tmp_path, "src/b.py",
           "pass_info = make_decorator(Info, ensure=True)\n\n"
           "Item = TypeVar(\"Item\", bound=Callable[..., Any])\n\n\n"
           "def with_info(fn):\n")
    findings = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 7)])
    assert findings == []
    # Same shape but the logic lines ARE identical (shifted by an
    # inserted blank, so nothing aligns): a real clone, kept.
    body = "    total = compute(value)\n    return total + 1\n"
    _write(tmp_path, "src/c.py", "def c(value):\n" + body + "\n\n")
    _write(tmp_path, "src/d.py", "\ndef d(value):\n" + body + "\n")
    findings = _jscpd(tmp_path, [("src/c.py", 1, "src/d.py", 1, 6)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    # Superseded phase 2b: ONE identical logic line among unlike
    # lines at low token similarity is a shape coincidence, not
    # duplication (the residual false clones shared 1-2 boilerplate
    # lines); several identical logic lines keep the clone.
    _write(tmp_path, "src/e.py",
           "alpha = first()\nshared = compute(value)\nbeta = second()\n"
           "gamma = third()\ndelta = fourth()\n")
    _write(tmp_path, "src/f.py",
           "one = uno()\ntwo = dos()\nshared = compute(value)\n"
           "three = tres()\nfour = cuatro()\n")
    findings = _jscpd(tmp_path, [("src/e.py", 1, "src/f.py", 1, 5)])
    assert findings == []
    _write(tmp_path, "src/g.py",
           "alpha = first()\nshared = compute(value)\n"
           "total = shared + offset\nlog(total)\nreturn total\n")
    _write(tmp_path, "src/h.py",
           "one = uno()\nshared = compute(value)\n"
           "total = shared + offset\nlog(total)\nreturn total\n")
    findings = _jscpd(tmp_path, [("src/g.py", 1, "src/h.py", 1, 5)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Called by test_jscpd_distinct_neighbouring_clones_not_merged,
# test_jscpd_docstring_fragment_beyond_gap_window_merges. Inputs: root, extra_doc_lines. Returns
# None.
def _method_pair(root, extra_doc_lines):
    """Two copies of one method: signature fragment, then a
    docstring-parameter fragment; copy A carries extra docstring
    lines between the fragments."""
    signature = ("def render(self,\n"
                 "           name: str,\n"
                 "           mode: str,\n"
                 "           strict: bool,\n"
                 "           **options: Any) -> str:\n")
    params = "".join(f"    :param arg{i}: argument {i}\n"
                     for i in range(9)) + (
              '    """\n'
              '    text = self._format(name, mode)\n'
              '    text = text.strip()\n'
              '    log(text)\n'
              '    return self._render(text)\n')
    extra = "".join(f"    Extra explanation line {i}.\n"
                    for i in range(extra_doc_lines))
    _write(root, "src/a.py", "class A:\n    " + signature.replace(
        "\n", "\n    ") + '    """Render the thing.\n' + extra
        + params)
    _write(root, "src/b.py", "class B:\n    " + signature.replace(
        "\n", "\n    ") + '    """Render the thing.\n' + params)


# Check that jscpd docstring fragment beyond gap window merges.
def test_jscpd_docstring_fragment_beyond_gap_window_merges(tmp_path):
    # Signature fragment at line 2 in both files; the docstring-
    # parameter fragment sits 20 lines later in A (extra docstring
    # text) but only a few lines later in B. One method pair, one
    # finding — the old both-sides gap window double-reported it.
    _method_pair(tmp_path, extra_doc_lines=18)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 2, "src/b.py", 2, 6),
        ("src/a.py", 26, "src/b.py", 8, 14),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    assert "src/a.py (line 26)" not in findings[0].message
    assert findings[0].message.count("src/b.py (line") == 1


# Check that jscpd distinct neighbouring clones not merged.
def test_jscpd_distinct_neighbouring_clones_not_merged(tmp_path):
    # Two code-heavy copied methods sitting close in the same
    # file pair are distinct clones, however small the gap on
    # one side: the widened window is for docstring fragments.
    logic = "    value = step(value)\n" * 30
    _write(tmp_path, "src/a.py", logic)
    _write(tmp_path, "src/b.py", logic)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/b.py", 1, 10),
        ("src/a.py", 12, "src/b.py", 25, 10),
    ])
    assert len(findings) == 2
    # A docstring fragment diverged beyond the bounded window does
    # not merge arbitrarily far. (Superseded phase 2b: the lone
    # signature fragment is scaffold with no identical code and
    # drops; the body fragment remains its own finding. Within
    # the window they tile into one, see the merge test above.)
    _method_pair(tmp_path, extra_doc_lines=40)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 2, "src/b.py", 2, 6),
        ("src/a.py", 48, "src/b.py", 8, 14),
    ])
    assert len(findings) == 1
    assert findings[0].line == 48


# Expected classification for jscpd idiom span not inflated to: Medium.
def test_jscpd_idiom_span_not_inflated_to_medium(tmp_path):
    # Clustered null-guard/delegation idiom: an 11-line span
    # whose substantive lines are the idiom itself (delegate
    # call, null guard, null sink, bare return) is honestly Low.
    idiom = ("    }\n\n    @Override\n"
             "    public void write(Out out, T value) {\n"
             "      if (value == null) {\n"
             "        out.nullValue();\n"
             "        return;\n"
             "      }\n"
             "      delegate().write(out, value);\n"
             "    }\n\n    @Override\n")
    _write(tmp_path, "src/A.java", idiom)
    _write(tmp_path, "src/B.java", idiom)
    findings = _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 11)])
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    # The same span carrying real logic instead of idiom stays
    # Medium: severity follows substantive logic, not span.
    logic = ("    }\n\n    @Override\n"
             "    public void write(Out out, T value) {\n"
             "      String text = format(value);\n"
             "      out.write(text.trim());\n"
             "      count += text.length();\n"
             "      last = value;\n"
             "      flush(out);\n"
             "    }\n\n    @Override\n")
    _write(tmp_path, "src/C.java", logic)
    _write(tmp_path, "src/D.java", logic)
    findings = _jscpd(tmp_path, [("src/C.java", 1, "src/D.java", 1, 11)])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Check that jscpd location list collapses subfragment starts.
def test_jscpd_location_list_collapses_subfragment_starts(tmp_path):
    # One copy reported as overlapping fragments lists its
    # earliest start once, not every sub-fragment start; a
    # genuinely separate copy in the same file stays listed.
    logic = "    value = step(value)\n" * 60
    _write(tmp_path, "src/a.py", logic)
    _write(tmp_path, "src/b.py", logic)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/b.py", 1, 18),
        ("src/a.py", 10, "src/b.py", 18, 18),
        ("src/a.py", 1, "src/b.py", 45, 10),
    ])
    assert len(findings) == 1
    message = findings[0].message
    assert message.count("src/b.py (line 1)") == 1
    assert "src/b.py (line 18)" not in message
    assert "src/b.py (line 45)" in message


# Expected classification for semgrep missing integrity inline and local: excluded.
def test_semgrep_missing_integrity_inline_and_local_dropped(tmp_path):
    rule = "html.security.audit.missing-integrity.missing-integrity"
    _write(tmp_path, "web/page.html",
           '<script src="/app.min.js"></script>\n'
           "<script>\n  start();\n</script>\n"
           '<link rel="stylesheet" href="styles.css">\n'
           '<script src="https://cdn.example.org/lib.js"></script>\n'
           '<link rel="stylesheet" href="//cdn.example.org/x.css">\n'
           '<link rel="stylesheet" type="text/css"\n'
           '  href="https://cdn.example.org/y.css" />\n')
    assert _semgrep(tmp_path, "web/page.html", rule, line=1) == []
    assert _semgrep(tmp_path, "web/page.html", rule, line=2) == []
    assert _semgrep(tmp_path, "web/page.html", rule, line=5) == []
    external = _semgrep(tmp_path, "web/page.html", rule, line=6)
    assert len(external) == 1
    assert external[0].severity == "Medium"
    assert len(_semgrep(tmp_path, "web/page.html", rule, line=7)) == 1
    assert len(_semgrep(tmp_path, "web/page.html", rule, line=8)) == 1
