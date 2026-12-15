# Pytest regression coverage for future, models, normalizer. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Regression tests for the 2026-12-12 external-tool false-positive audit.

694 Critical/High findings on 6 real repos, ZERO true at stated
severity. Every root-cause fix is pinned here in BOTH directions:
the false/test-context case must not fire at Critical/High, and the
true/production case MUST still fire at full severity. All fixtures
are synthetic and generic — no repo/file/identifier from the audited
projects is hard-coded in the implementation or needed here.
"""
import json

from codescope import future, normalizer
from codescope.models import dedup_findings


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_dep_test_lockfile_capped_low, test_biome_test_context_capped_low. Inputs: root,
# rel, text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_test_context_capped_low, test_biome_style_like_rules_are_low. Inputs: root,
# rel, category, severity, line, message. Returns normalize result.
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


# Called by test_semgrep_js_rule_on_go_test_dropped, test_semgrep_js_template_rule_not_dropped.
# Inputs: root, rel, check_id, severity, line. Returns normalize result.
def _semgrep(root, rel, check_id, severity="ERROR", line=1):
    raw = json.dumps({"results": [{
        "check_id": check_id,
        "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": severity, "message": f"{check_id} hit"},
    }]})
    return normalizer.normalize("semgrep", raw, root)


# Called by test_secret_placeholder_capped_low, test_secret_docs_example_capped_low. Inputs: root,
# rel, rule, line. Returns normalize result.
def _gitleaks(root, rel, rule="generic-api-key", line=1):
    raw = json.dumps([{
        "RuleID": rule, "File": str(root / rel), "StartLine": line,
        "Description": "Generic API Key", "Secret": "REDACTED",
    }])
    return normalizer.normalize("gitleaks", raw, root)


# ---------------------------------------------------------------- Biome

# Run the case in a disposable directory to isolate filesystem state.
def test_biome_assist_is_low_not_critical(tmp_path):
    """organizeImports (assist) was Critical on axios x134."""
    _write(tmp_path, "src/app.js", "import b from 'b';\nimport a from 'a';\n")
    findings = _biome(tmp_path, "src/app.js", "assist/source/organizeImports")
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_lint_categories_capped_at_medium(tmp_path):
    """correctness/suspicious/performance: Medium at most, even
    when Biome reports severity=error (was Critical). Complexity
    is Low at most (round 4: noImportantStyles escaped the Low
    its sibling complexity rules already had)."""
    _write(tmp_path, "lib/util.js", "var x = 1;\n")
    for category in ("lint/correctness/noUnusedVariables",
                     "lint/suspicious/noExplicitAny",
                     "lint/performance/noDelete"):
        findings = _biome(tmp_path, "lib/util.js", category)
        assert len(findings) == 1, category
        assert findings[0].severity == "Medium", category
    findings = _biome(tmp_path, "lib/util.js",
                      "lint/complexity/noForEach")
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_style_like_rules_are_low(tmp_path):
    """Named idiom/style rules below their category cap."""
    _write(tmp_path, "lib/util.js", "if (x) { var y = 1; }\n")
    for category in ("lint/correctness/noInnerDeclarations",
                     "lint/suspicious/noAssignInExpressions",
                     "lint/suspicious/noShadowRestrictedNames",
                     "lint/suspicious/useIterableCallbackReturn"):
        findings = _biome(tmp_path, "lib/util.js", category)
        assert findings[0].severity == "Low", category


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_security_rule_still_fires_high(tmp_path):
    """A real Biome security rule in production code stays High."""
    _write(tmp_path, "src/view.jsx", "el.innerHTML = userInput;\n")
    findings = _biome(tmp_path, "src/view.jsx",
                      "lint/security/noDangerouslySetInnerHtml")
    assert len(findings) == 1
    assert findings[0].severity == "High"


# Expected classification for biome parse error stays: Critical.
def test_biome_parse_error_stays_critical(tmp_path):
    _write(tmp_path, "src/broken.js", "function {\n")
    findings = _biome(tmp_path, "src/broken.js", "parse")
    assert findings[0].severity == "Critical"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_duplicate_hook_locally_bound_is_dropped(tmp_path):
    """`var after = require('after')` is not a Mocha hook (express x20)."""
    _write(tmp_path, "test/app.js",
           "var after = require('after');\n"
           "it('x', function (done) { var cb = after(2, done); });\n")
    findings = _biome(tmp_path, "test/app.js",
                      "lint/suspicious/noDuplicateTestHooks", line=2,
                      message="Do not duplicate the `after` hook.")
    assert findings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_duplicate_hook_real_still_fires_low(tmp_path):
    """A real duplicated hook (name bound nowhere) still surfaces."""
    _write(tmp_path, "test/app.js",
           "describe('x', function () {\n  after(function () {});\n"
           "  after(function () {});\n});\n")
    findings = _biome(tmp_path, "test/app.js",
                      "lint/suspicious/noDuplicateTestHooks", line=3,
                      message="Do not duplicate the `after` hook.")
    assert len(findings) == 1
    assert findings[0].severity == "Low"


# Run the case in a disposable directory to isolate filesystem state.
def test_biome_global_assign_cjs_exports_dropped_real_kept(tmp_path):
    """CommonJS `exports =` is a wrapper binding, not a global leak;
    assigning to a real undeclared global still fires."""
    _write(tmp_path, "lib/app.js",
           "var app = exports = module.exports = {};\nleaked = 1;\n")
    dropped = _biome(tmp_path, "lib/app.js",
                     "lint/suspicious/noGlobalAssign", line=1,
                     message="Do not assign to the global variable `exports`.")
    assert dropped == []
    kept = _biome(tmp_path, "lib/app.js",
                  "lint/suspicious/noGlobalAssign", line=2,
                  message="Do not assign to the global variable `leaked`.")
    assert len(kept) == 1
    assert kept[0].severity == "Medium"


# Expected classification for biome test context capped: Low.
def test_biome_test_context_capped_low(tmp_path):
    _write(tmp_path, "test/util.test.js", "var unused = 1;\n")
    findings = _biome(tmp_path, "test/util.test.js",
                      "lint/correctness/noUnusedVariables")
    assert findings[0].severity == "Low"
    assert "test-context" in findings[0].message


# -------------------------------------------------------------- Semgrep

WS_RULE = "javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket"
REACT_RULE = "typescript.react.security.react-insecure-request.react-insecure-request"


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_js_rule_on_json_test_data_dropped(tmp_path):
    """WHATWG-style JSON test vectors: JS rule on data, not code."""
    _write(tmp_path, "tests/models/vectors.json",
           '{"input": "ws://example.com/"}\n')
    assert _semgrep(tmp_path, "tests/models/vectors.json", WS_RULE) == []


# Expected classification for semgrep JS rule on go test: excluded.
def test_semgrep_js_rule_on_go_test_dropped(tmp_path):
    _write(tmp_path, "middleware/util_test.go",
           'var origins = []string{"ws://example.com"}\n')
    assert _semgrep(tmp_path, "middleware/util_test.go", WS_RULE) == []


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_insecure_websocket_production_still_critical(tmp_path):
    """Real ws:// connection in production JS keeps full severity."""
    _write(tmp_path, "src/socket.js",
           "const ws = new WebSocket('ws://api.real-service.internal/feed');\n")
    findings = _semgrep(tmp_path, "src/socket.js", WS_RULE)
    assert len(findings) == 1
    assert findings[0].severity == "Critical"


# Expected classification for semgrep insecure websocket test context: Low.
def test_semgrep_insecure_websocket_test_context_low(tmp_path):
    _write(tmp_path, "src/socket.test.js",
           "const ws = new WebSocket('ws://api.real-service.internal/feed');\n")
    findings = _semgrep(tmp_path, "src/socket.test.js", WS_RULE)
    assert findings[0].severity == "Low"
    assert "test-context" in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_react_insecure_request_smoke_test_low_prod_full(tmp_path):
    """Smoke tests with mock transport (axios x89) cap at Low; the
    same pattern in production code keeps full severity."""
    _write(tmp_path, "tests/smoke/client.js",
           "client.get('http://example.com/data');\n")
    test_findings = _semgrep(tmp_path, "tests/smoke/client.js", REACT_RULE)
    assert test_findings[0].severity == "Low"
    _write(tmp_path, "src/client.js",
           "fetch('http://api.real-service.internal/data');\n")
    prod_findings = _semgrep(tmp_path, "src/client.js", REACT_RULE)
    assert prod_findings[0].severity == "Critical"


# Check that semgrep example host production capped real host not.
def test_semgrep_example_host_production_capped_real_host_not(tmp_path):
    _write(tmp_path, "src/demo.js", "fetch('http://example.com/data');\n")
    assert _semgrep(tmp_path, "src/demo.js", REACT_RULE)[0].severity == "Low"
    _write(tmp_path, "src/real.js",
           "fetch('http://example.com.evil-host.net/data');\n")
    assert _semgrep(tmp_path, "src/real.js", REACT_RULE)[0].severity == "Critical"


EJS_RULE = ("javascript.express.security.audit.xss.ejs.explicit-unescape"
            ".template-explicit-unescape")


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_js_template_rule_not_dropped(tmp_path):
    """JS template files embed JS: a javascript.* rule on .ejs/.hbs/
    .pug is a real finding — capped in example context, full
    severity in production views, never silently dropped by the
    language scope (regression: express examples/auth/views/
    login.ejs vanished at every severity after the audit fixes)."""
    _write(tmp_path, "examples/auth/views/login.ejs",
           "<%- message %>\n")
    example = _semgrep(tmp_path, "examples/auth/views/login.ejs",
                       EJS_RULE, severity="WARNING")
    assert len(example) == 1
    assert example[0].severity == "Low"
    assert "example-context" in example[0].message
    for rel in ("views/login.ejs", "views/page.hbs", "views/page.pug"):
        _write(tmp_path, rel, "<%- message %>\n")
        prod = _semgrep(tmp_path, rel, EJS_RULE, severity="WARNING")
        assert len(prod) == 1, rel
        assert prod[0].severity == "Medium", rel


# Check that semgrep python rule on python still fires.
def test_semgrep_python_rule_on_python_still_fires(tmp_path):
    _write(tmp_path, "src/app.py", "eval(user_input)\n")
    findings = _semgrep(
        tmp_path, "src/app.py",
        "python.lang.security.audit.eval-detected.eval-detected")
    assert findings[0].severity == "Critical"


# --------------------------------------------------------------- Secrets

KEY_TEXT = "-----BEGIN PRIVATE KEY-----\nMIIBfakefakefake\n-----END PRIVATE KEY-----\n"


# Run the case in a disposable directory to isolate filesystem state.
def test_secret_fixture_key_three_tools_dedup_to_one_low(tmp_path):
    """Same fixture key via semgrep+gitleaks+trivy (echo x3) -> one Low."""
    _write(tmp_path, "_fixture/certs/key.pem", KEY_TEXT)
    semgrep = _semgrep(
        tmp_path, "_fixture/certs/key.pem",
        "generic.secrets.security.detected-private-key.detected-private-key",
        line=1)
    gitleaks = _gitleaks(tmp_path, "_fixture/certs/key.pem",
                         rule="private-key", line=1)
    trivy_raw = json.dumps({"Results": [{
        "Target": "_fixture/certs/key.pem",
        "Secrets": [{"RuleID": "private-key", "Title": "Private Key",
                     "StartLine": 2}],
    }]})
    trivy = normalizer.normalize("trivy", trivy_raw, tmp_path)
    all_findings = semgrep + gitleaks + trivy
    assert len(all_findings) == 3
    assert all(f.severity == "Low" for f in all_findings)
    assert len(dedup_findings(all_findings)) == 1


# Expected classification for secret production key still fires: High.
def test_secret_production_key_still_fires_high(tmp_path):
    _write(tmp_path, "config/prod_key.pem", KEY_TEXT)
    findings = _gitleaks(tmp_path, "config/prod_key.pem",
                         rule="private-key", line=1)
    assert findings[0].severity == "High"
    assert "context" not in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_secret_rfc6455_sample_nonce_dropped_real_key_kept(tmp_path):
    """RFC 6455 sample Sec-WebSocket-Key nonce is not a credential;
    a real-looking key on another line still fires High."""
    _write(tmp_path, "middleware/proxy_test.go",
           'req := "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n"\n'
           'apiKey := "xK9mQ2vLp7Rt4Zw8Nb3Hs6Yd1Fg5Jc0A"\n')
    assert _gitleaks(tmp_path, "middleware/proxy_test.go", line=1) == []
    kept = _gitleaks(tmp_path, "src/config.go", line=2)
    # same line content via a production path copy
    _write(tmp_path, "src/config.go",
           'apiKey := "xK9mQ2vLp7Rt4Zw8Nb3Hs6Yd1Fg5Jc0A"\n')
    kept = _gitleaks(tmp_path, "src/config.go", line=1)
    assert kept[0].severity == "High"


# Run the case in a disposable directory to isolate filesystem state.
def test_secret_docs_example_capped_low(tmp_path):
    """Docs example SECRET_KEY (flask x6): Low, labelled, still shown."""
    _write(tmp_path, "docs/config.rst",
           "SECRET_KEY = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4'\n")
    findings = _gitleaks(tmp_path, "docs/config.rst", line=1)
    assert findings[0].severity == "Low"
    assert "docs-context" in findings[0].message


# Expected classification for secret placeholder capped: Low.
def test_secret_placeholder_capped_low(tmp_path):
    _write(tmp_path, "src/settings.py",
           "SECRET_KEY = 'change-me-in-production-123456'\n")
    findings = _gitleaks(tmp_path, "src/settings.py", line=1)
    assert findings[0].severity == "Low"


# ----------------------------------------------------------- Dependencies

# Called by test_dep_test_lockfile_capped_low, test_dep_test_section_pin_capped_low. Inputs: root,
# manifest_rel, pkg, version, advisory, aliases, max_severity. Returns dumps result.
def _osv_raw(root, manifest_rel, pkg, version, advisory="GHSA-aaaa-bbbb-cccc",
             aliases=("CVE-2024-0001",), max_severity="9.8"):
    return json.dumps({"results": [{
        "source": {"path": str(root / manifest_rel), "type": "lockfile"},
        "packages": [{
            "package": {"name": pkg, "version": version,
                        "ecosystem": "PyPI"},
            "groups": [{"ids": [advisory], "aliases": list(aliases),
                        "max_severity": max_severity}],
            "vulnerabilities": [{
                "id": advisory, "aliases": list(aliases),
                "summary": f"{pkg} vulnerability",
                "database_specific": {"severity": "CRITICAL"},
            }],
        }],
    }]})


# Called by test_dep_osv_trivy_same_advisory_dedup_to_one,
# test_dep_go_indirect_and_test_only_medium_prod_full. Inputs: manifest_rel, pkg, version,
# advisory, severity. Returns dumps result.
def _trivy_vuln_raw(manifest_rel, pkg, version, advisory="CVE-2024-0001",
                    severity="CRITICAL"):
    return json.dumps({"Results": [{
        "Target": manifest_rel,
        "Vulnerabilities": [{
            "VulnerabilityID": advisory, "PkgName": pkg,
            "InstalledVersion": version, "FixedVersion": "9.9.9",
            "Severity": severity, "Title": f"{pkg} vulnerability",
        }],
    }]})


# Check that dep runtime pin keeps full severity.
def test_dep_runtime_pin_keeps_full_severity(tmp_path):
    _write(tmp_path, "requirements.txt", "requests==2.18.0\n")
    findings = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "requirements.txt", "requests", "2.18.0"),
        tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == "Critical"
    assert findings[0].rule_id == "CVE-2024-0001"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_test_section_pin_capped_low(tmp_path):
    """requirements pin under a Tests header (httpx cryptography)."""
    _write(tmp_path, "requirements.txt",
           "requests==2.32.0\n\n# Tests & Linting\ncryptography==45.0.7\n")
    findings = normalizer.normalize(
        "osv",
        _osv_raw(tmp_path, "requirements.txt", "cryptography", "45.0.7"),
        tmp_path)
    assert findings[0].severity == "Low"
    assert "test-only" in findings[0].message


# Expected classification for dep example manifest capped: Low.
def test_dep_example_manifest_capped_low(tmp_path):
    _write(tmp_path, "examples/app/requirements.txt", "werkzeug==2.3.3\n")
    findings = normalizer.normalize(
        "osv",
        _osv_raw(tmp_path, "examples/app/requirements.txt",
                 "werkzeug", "2.3.3"),
        tmp_path)
    assert findings[0].severity == "Low"
    assert "example manifest" in findings[0].message


# Check that dep package lock dev flag medium runtime full.
def test_dep_package_lock_dev_flag_medium_runtime_full(tmp_path):
    _write(tmp_path, "package-lock.json", json.dumps({
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/minimatch": {"version": "4.2.1", "dev": True},
            "node_modules/lodash": {"version": "3.10.0"},
        }}))
    dev = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "package-lock.json", "minimatch", "4.2.1"),
        tmp_path)
    assert dev[0].severity == "Medium"
    assert "dev-only" in dev[0].message
    runtime = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "package-lock.json", "lodash", "3.10.0"),
        tmp_path)
    assert runtime[0].severity == "Critical"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_test_lockfile_capped_low(tmp_path):
    """Nested test lockfile (axios tests/module/.../package-lock.json)."""
    _write(tmp_path, "tests/module/package-lock.json", json.dumps({
        "packages": {
            "": {"name": "t", "version": "1.0.0"},
            "node_modules/minimatch": {"version": "4.2.1", "dev": True},
        }}))
    findings = normalizer.normalize(
        "osv",
        _osv_raw(tmp_path, "tests/module/package-lock.json",
                 "minimatch", "4.2.1"),
        tmp_path)
    assert findings[0].severity == "Low"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_uv_lock_dev_group_medium_runtime_full(tmp_path):
    """uv.lock: dev/docs-group-only pin caps, runtime pin does not."""
    _write(tmp_path, "uv.lock", """
version = 1

[[package]]
name = "myapp"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[package.dev-dependencies]
docs = [{ name = "sphinx" }]
dev = [{ name = "ruff" }]

[[package]]
name = "requests"
version = "2.18.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.21.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "sphinx"
version = "7.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "certifi" }]

[[package]]
name = "certifi"
version = "2024.1.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.5.0"
source = { registry = "https://pypi.org/simple" }
""")
    docs_only = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "uv.lock", "certifi", "2024.1.1"), tmp_path)
    assert docs_only[0].severity == "Low"  # docs group only
    dev_only = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "uv.lock", "ruff", "0.5.0"), tmp_path)
    assert dev_only[0].severity == "Medium"  # dev group: executed in CI
    runtime = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "uv.lock", "urllib3", "1.21.1"), tmp_path)
    assert runtime[0].severity == "Critical"  # transitive of runtime dep


# Check that dep go indirect and test only medium prod full.
def test_dep_go_indirect_and_test_only_medium_prod_full(tmp_path):
    _write(tmp_path, "go.mod",
           "module example.com/app\n\n"
           "require golang.org/x/net v0.57.0\n\n"
           "require golang.org/x/text v0.40.0 // indirect\n\n"
           "require github.com/pkg/errors v0.9.1\n")
    _write(tmp_path, "server_test.go",
           'package app\nimport _ "golang.org/x/net/http2"\n')
    _write(tmp_path, "main.go",
           'package main\nimport _ "github.com/pkg/errors"\n')
    test_only = normalizer.normalize(
        "trivy", _trivy_vuln_raw("go.mod", "golang.org/x/net", "v0.57.0"),
        tmp_path)
    assert test_only[0].severity == "Medium"
    assert "test-only" in test_only[0].message
    indirect = normalizer.normalize(
        "trivy", _trivy_vuln_raw("go.mod", "golang.org/x/text", "v0.40.0"),
        tmp_path)
    assert indirect[0].severity == "Medium"
    assert "indirect" in indirect[0].message
    prod = normalizer.normalize(
        "trivy",
        _trivy_vuln_raw("go.mod", "github.com/pkg/errors", "v0.9.1"),
        tmp_path)
    assert prod[0].severity == "Critical"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_phantom_version_dropped_pinned_kept(tmp_path):
    """Scanner-resolved version pinned nowhere (httpx certifi/h11)
    drops; the pinned package in the same manifest still fires."""
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "app"\n'
           'dependencies = ["certifi", "requests==2.18.0"]\n')
    _write(tmp_path, "requirements.txt", "requests==2.18.0\n")
    phantom = normalizer.normalize(
        "osv",
        _osv_raw(tmp_path, "requirements.txt", "certifi", "2026.7.22"),
        tmp_path)
    assert phantom == []
    pinned = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "requirements.txt", "requests", "2.18.0"),
        tmp_path)
    assert len(pinned) == 1
    assert pinned[0].severity == "Critical"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_osv_group_aliases_collapse_to_one(tmp_path):
    """PYSEC + GHSA ids of one advisory are one finding, CVE id,
    group max_severity (not the PYSEC copy's default Medium)."""
    _write(tmp_path, "requirements.txt", "pycrypto==2.6.1\n")
    raw = json.dumps({"results": [{
        "source": {"path": str(tmp_path / "requirements.txt")},
        "packages": [{
            "package": {"name": "pycrypto", "version": "2.6.1"},
            "groups": [{"ids": ["PYSEC-2017-94", "GHSA-cq27-v7xp-c356"],
                        "aliases": ["CVE-2013-7459", "GHSA-cq27-v7xp-c356",
                                    "PYSEC-2017-94"],
                        "max_severity": "9.8"}],
            "vulnerabilities": [
                {"id": "PYSEC-2017-94", "aliases": ["CVE-2013-7459"]},
                {"id": "GHSA-cq27-v7xp-c356", "aliases": ["CVE-2013-7459"],
                 "summary": "Buffer overflow",
                 "database_specific": {"severity": "CRITICAL"}},
            ],
        }],
    }]})
    findings = normalizer.normalize("osv", raw, tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "CVE-2013-7459"
    assert findings[0].severity == "Critical"


# Run the case in a disposable directory to isolate filesystem state.
def test_dep_osv_trivy_same_advisory_dedup_to_one(tmp_path):
    """OSV (GHSA, alias CVE) + Trivy (CVE) on the same pin: one finding."""
    _write(tmp_path, "requirements.txt", "requests==2.18.0\n")
    osv = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "requirements.txt", "requests", "2.18.0"),
        tmp_path)
    trivy = normalizer.normalize(
        "trivy", _trivy_vuln_raw("requirements.txt", "requests", "2.18.0"),
        tmp_path)
    assert len(osv) == len(trivy) == 1
    merged = dedup_findings(osv + trivy)
    assert len(merged) == 1
    assert merged[0].severity == "Critical"


# Check that dep OSV trivy different advisories stay separate.
def test_dep_osv_trivy_different_advisories_stay_separate(tmp_path):
    _write(tmp_path, "requirements.txt", "requests==2.18.0\n")
    osv = normalizer.normalize(
        "osv", _osv_raw(tmp_path, "requirements.txt", "requests", "2.18.0"),
        tmp_path)
    trivy = normalizer.normalize(
        "trivy",
        _trivy_vuln_raw("requirements.txt", "requests", "2.18.0",
                        advisory="CVE-2024-9999"),
        tmp_path)
    assert len(dedup_findings(osv + trivy)) == 2


# ------------------------------------------------------------------ F1

# Expected classification for F1 dev dependency deprecated capped: Medium.
def test_f1_dev_dependency_deprecated_capped_medium(tmp_path):
    _write(tmp_path, "package.json", json.dumps({
        "dependencies": {"moment": "^2.29.4"},
        "devDependencies": {"request": "^2.88.0"},
    }))
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["moment"].scope == "runtime"
    assert deps["request"].scope == "dev"
    runtime = future._findings_for_dep(deps["moment"], True, None)
    assert runtime[0].severity == "High"
    dev = future._findings_for_dep(deps["request"], True, None)
    assert dev[0].severity == "Medium"


# Expected classification for F1 example manifest deprecated capped: Low.
def test_f1_example_manifest_deprecated_capped_low(tmp_path):
    _write(tmp_path, "examples/demo/package.json", json.dumps({
        "dependencies": {"moment": "^2.29.4"},
    }))
    deps = future.parse_manifests(tmp_path)
    assert deps[0].scope == "example"
    findings = future._findings_for_dep(deps[0], True, None)
    assert findings[0].severity == "Low"
