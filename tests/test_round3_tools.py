# Pytest regression coverage for models, normalizer, scanner, tools, vendored. Fixtures supply the
# inputs. Tests return no value and report mismatches through assertions.
"""Regression tests for audit round 3, phase 2 stream B
(external tools / normalizer).

Every fix is pinned in BOTH directions: the false /
wrong-severity shape must drop or cap as designed, and the true
production shape MUST still fire at full severity. Fixtures are
synthetic and generic; secret-shaped values are built
dynamically so no credential-shaped literal sits in this file.
"""
import json
import sys

from codescope import normalizer, scanner, tools
from codescope.models import dedup_findings
from codescope.vendored import is_vendored


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by _repeated_block_files, test_semgrep_go_mechanisms. Inputs: root, rel, text. Returns
# path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_biome_getter_return_is_low, test_biome_parse_errors_one_per_file. Inputs: root,
# diags. Returns normalize result.
def _biome(root, diags):
    """diags: [(rel, category, severity, line)]"""
    raw = json.dumps({"diagnostics": [{
        "severity": severity,
        "message": f"{category} finding",
        "category": category,
        "location": {"path": str(root / rel),
                     "start": {"line": line, "column": 1},
                     "end": {"line": line, "column": 2}},
    } for rel, category, severity, line in diags]})
    return normalizer.normalize("biome", raw, root)


# Called by test_semgrep_go_mechanisms, test_semgrep_js_mechanisms. Inputs: root, rel, check_id,
# severity, line. Returns normalize result.
def _semgrep(root, rel, check_id, severity="WARNING", line=1):
    raw = json.dumps({"results": [{
        "check_id": check_id,
        "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": severity, "message": f"{check_id} hit"},
    }]})
    return normalizer.normalize("semgrep", raw, root)


# Called by test_trivy_k8s_nested_and_cross_tool_dedup,
# test_semgrep_go_direct_write_static_and_dedup. Inputs: root, items. Returns normalize result.
def _semgrep_many(root, items):
    raw = json.dumps({"results": [{
        "check_id": check_id, "path": str(root / rel),
        "start": {"line": line, "col": 1},
        "extra": {"severity": severity, "message": f"{check_id} hit"},
    } for rel, check_id, severity, line in items]})
    return normalizer.normalize("semgrep", raw, root)


# Convert the synthetic clone pairs to findings using the production normalizer.
# Called by test_jscpd_dist_clone_dropped, test_jscpd_contained_fragment_deduped. Inputs: root,
# clones. Returns normalize result.
def _jscpd(root, clones):
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start},
        "secondFile": {"name": str(root / second), "start": second_start},
        "lines": lines, "tokens": 50,
    } for first, first_start, second, second_start, lines in clones]})
    return normalizer.normalize("jscpd", raw, root)


# Called by test_lizard_iife_wrapper_capped_named_kept. Inputs: root, rel, ccn, func, line. Returns
# normalize result.
def _lizard(root, rel, ccn, func="work", line=1):
    csv_text = (
        f"40,{ccn},200,1,40,"
        f'"{func}@{line}-{line + 39}@{root / rel}",'
        f'"{root / rel}","{func}","{func} x",{line},{line + 39}\n')
    return normalizer.normalize("lizard", csv_text, root)


# Called by _trivy_advisory, test_trivy_dockerfile_dev_image_caps. Inputs: root, results. Returns
# normalize result.
def _trivy(root, results):
    return normalizer.normalize(
        "trivy", json.dumps({"Results": results}), root)


_LOGIC = "".join(f"    total = total + step_{i}(value)\n"
                 for i in range(12))


# ------------------------------------------------------------- context

# Check that underscore prefixed context dirs.
def test_underscore_prefixed_context_dirs(tmp_path):
    assert normalizer.path_context("_examples/rest/go.mod") == "example"
    assert normalizer.path_context("_testdata/cases.json") == "fixture"
    assert normalizer.path_context("_docs/guide.md") == "docs"
    assert normalizer.path_context("perf/perf.js") == "example"
    # Anchored matching still holds for lookalike names.
    assert normalizer.path_context("_contest/main.go") is None
    assert normalizer.path_context("src/_private/mod.py") is None
    assert normalizer.path_context("lib/server.go") is None


# Check that examples context caps semgrep and dependency.
def test_examples_context_caps_semgrep_and_dependency(tmp_path):
    _write(tmp_path, "_examples/hello/main.go",
           'package main\n\nfunc main() { http.ListenAndServe(":3333", r) }\n')
    _write(tmp_path, "server.go",
           'package main\n\nfunc main() { http.ListenAndServe(":3333", r) }\n')
    rule = "go.lang.security.audit.net.use-tls.use-tls"
    capped = _semgrep(tmp_path, "_examples/hello/main.go", rule, line=3)
    assert len(capped) == 1 and capped[0].severity == "Low"
    assert "example-context" in capped[0].message
    prod = _semgrep(tmp_path, "server.go", rule, line=3)
    assert len(prod) == 1 and prod[0].severity == "Medium"

    # Dependency finding in an example manifest caps Low too.
    _write(tmp_path, "_examples/rest/go.mod",
           "module example/rest\n\nrequire example.com/lib v1.0.0\n")
    _write(tmp_path, "go.mod",
           "module example/app\n\nrequire example.com/lib v1.0.0\n")
    vuln = {"VulnerabilityID": "CVE-2026-00001",
            "PkgName": "example.com/lib",
            "InstalledVersion": "v1.0.0", "Severity": "HIGH",
            "Title": "bad lib", "FixedVersion": "v1.0.1"}
    findings = _trivy(tmp_path, [
        {"Target": "_examples/rest/go.mod", "Vulnerabilities": [vuln]},
        {"Target": "go.mod", "Vulnerabilities": [vuln]},
    ])
    by_file = {f.file: f for f in findings}
    assert by_file["_examples/rest/go.mod"].severity == "Low"
    assert "example manifest" in by_file["_examples/rest/go.mod"].message
    assert by_file["go.mod"].severity in ("Medium", "High")


# ---------------------------------------------------- vendored/generated

# Check that vendored generated asset detection.
def test_vendored_generated_asset_detection(tmp_path):
    cases = {
        "example/App/wwwroot/lib/bootstrap/dist/js/bootstrap.bundle.js": True,
        "example/App/wwwroot/css/site.css": False,
        "dist/lib.js": True,
        "src/lib.js": False,
        "src/app.min.css": True,
        "src/app.min.js": True,
        "src/app.css": False,
        "lib/util.js": False,
    }
    for rel, expected in cases.items():
        _write(tmp_path, rel, "var x = 1;\n")
        assert is_vendored(tmp_path, rel) is expected, rel
    _write(tmp_path, "src/bundle.js",
           "(function webpackUniversalModuleDefinition(root, factory) "
           "{})();\n")
    assert is_vendored(tmp_path, "src/bundle.js") is True
    _write(tmp_path, "src/plain.js", "function work() { return 1; }\n")
    assert is_vendored(tmp_path, "src/plain.js") is False


# Check that biome vendored findings dropped own kept.
def test_biome_vendored_findings_dropped_own_kept(tmp_path):
    _write(tmp_path, "example/App/wwwroot/lib/jquery/jquery.js",
           "var x = 1;\n")
    _write(tmp_path, "src/app.js", "var y = 2;\n")
    findings = _biome(tmp_path, [
        ("example/App/wwwroot/lib/jquery/jquery.js",
         "lint/complexity/noArguments", "error", 1),
        ("src/app.js", "lint/correctness/noUnusedVariables", "error", 1),
    ])
    assert [f.file for f in findings] == ["src/app.js"]
    assert findings[0].severity == "Medium"


# Expected classification for jscpd dist clone: excluded.
def test_jscpd_dist_clone_dropped(tmp_path):
    body = "".join(f"value = step_{i}(value);\n" for i in range(12))
    _write(tmp_path, "src/lib.js", body)
    _write(tmp_path, "dist/lib.js", body)
    _write(tmp_path, "src/other.js", body)
    assert _jscpd(tmp_path, [("src/lib.js", 1, "dist/lib.js", 1, 12)]) == []
    kept = _jscpd(tmp_path, [("src/lib.js", 1, "src/other.js", 1, 12)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# ---------------------------------------------------------------- biome

# Run the case in a disposable directory to isolate filesystem state.
def test_biome_parse_errors_one_per_file(tmp_path):
    """Superseded phase 2b: parse/IO errors in fixture DATA
    (fuzz resources, placeholder static assets) drop entirely;
    production parse stays Critical once per file, and actual
    test SOURCE that does not parse stays Low (both directions).
    Parse findings carry the canonical SYNTAX identity."""
    _write(tmp_path, "src/test/resources/data/fuzz.json", "{bad\n")
    _write(tmp_path, "src/app.js", "function broken( {\n")
    _write(tmp_path, "test/assets/app.css", "### TestFile ###\n")
    _write(tmp_path, "test/app.test.js", "function broken( {\n")
    findings = _biome(tmp_path, [
        ("src/test/resources/data/fuzz.json", "parse", "error", 1),
        ("src/test/resources/data/fuzz.json", "parse", "error", 2),
        ("src/test/resources/data/fuzz.json", "parse", "error", 3),
        ("src/app.js", "parse", "error", 1),
        ("src/app.js", "parse", "error", 1),
        ("test/assets/app.css", "parse", "error", 1),
        ("test/assets/app.css", "parse", "error", 2),
        ("src/test/resources/data/fuzz.json", "fs/io", "error", 0),
        ("test/app.test.js", "parse", "error", 1),
    ])
    by_file = {f.file: f for f in findings}
    assert len(findings) == 2, findings
    prod = by_file["src/app.js"]
    assert prod.rule_id == "SYNTAX"
    assert prod.severity == "Critical"  # production parse stays Critical
    assert "1 further parse error" in prod.message
    test_source = by_file["test/app.test.js"]
    assert test_source.rule_id == "SYNTAX"
    assert test_source.severity == "Low"
    assert "test-context" in test_source.message


# Check that biome unknown type selector custom elements.
def test_biome_unknown_type_selector_custom_elements(tmp_path):
    _write(tmp_path, "wwwroot/css/site.css",
           "app {\n  color: red;\n}\nmy-widget {\n  color: blue;\n}\n"
           "divv {\n  color: green;\n}\n")
    _write(tmp_path, "wwwroot/index.html", "<app>Loading</app>\n")
    rule = "lint/correctness/noUnknownTypeSelector"
    # Framework root element present in the project's HTML: drop.
    assert _biome(tmp_path, [("wwwroot/css/site.css", rule, "error", 1)]) == []
    # Hyphenated custom element: valid by definition, drop.
    assert _biome(tmp_path, [("wwwroot/css/site.css", rule, "error", 4)]) == []
    # Unknown selector matching no tag anywhere: kept, Low.
    kept = _biome(tmp_path, [("wwwroot/css/site.css", rule, "error", 7)])
    assert len(kept) == 1 and kept[0].severity == "Low"


# Expected classification for biome getter return is: Low.
def test_biome_getter_return_is_low(tmp_path):
    _write(tmp_path, "lib/request.js",
           "get value() {\n  if (this._v) return this._v;\n}\n")
    findings = _biome(tmp_path, [
        ("lib/request.js", "lint/suspicious/useGetterReturn", "error", 1)])
    assert len(findings) == 1 and findings[0].severity == "Low"
    # A real correctness bug in the same category stays Medium.
    _write(tmp_path, "lib/other.js", "const unused = 1;\n")
    kept = _biome(tmp_path, [
        ("lib/other.js", "lint/correctness/noUnusedVariables", "error", 1)])
    assert kept[0].severity == "Medium"


# ---------------------------------------------------------------- jscpd

# Expected classification for jscpd docstring only clone: excluded.
def test_jscpd_docstring_only_clone_dropped(tmp_path):
    shared = "".join(f"    Shared doc line {i}.\n" for i in range(6))
    own_a = "".join(f"    Alpha detail {i}.\n" for i in range(6))
    own_b = "".join(f"    Beta detail {i}.\n" for i in range(6))
    _write(tmp_path, "src/a.py",
           'def a():\n    """\n' + shared + own_a + '    """\n')
    _write(tmp_path, "src/b.py",
           'def b():\n    """\n' + shared + own_b + '    """\n')
    assert _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 13)]) == []


# Expected classification for jscpd docstring changelog not: Medium.
def test_jscpd_docstring_changelog_not_medium(tmp_path):
    changelog = "".join(
        f"    .. versionchanged:: 1.{i}\n"
        f"       Shared changelog text {i}.\n" for i in range(5))
    _write(tmp_path, "src/a.py",
           'def a():\n    """Summary.\n\n' + changelog + '    """\n'
           "    return 1\n")
    _write(tmp_path, "src/b.py",
           'def b():\n    """Summary.\n\n' + changelog + '    """\n'
           "    return 2\n")
    findings = _jscpd(tmp_path, [("src/a.py", 4, "src/b.py", 4, 10)])
    assert all(f.severity == "Low" for f in findings)


# Expected classification for jscpd signature parity low logic: Medium.
def test_jscpd_signature_parity_low_logic_medium(tmp_path):
    parity = (
        "    @Override\n"
        "    public String render(String name,\n"
        "                         String mode,\n"
        "                         boolean strict) {\n"
        "        return delegate.render(name);\n"
        "    }\n")
    _write(tmp_path, "src/A.java", "class A {\n" + parity + "}\n")
    _write(tmp_path, "src/B.java", "class B {\n" + parity + "}\n")
    findings = _jscpd(tmp_path, [("src/A.java", 2, "src/B.java", 2, 6)])
    assert len(findings) == 1 and findings[0].severity == "Low"

    _write(tmp_path, "src/a.py", "def a(value):\n" + _LOGIC)
    _write(tmp_path, "src/b.py", "def b(value):\n" + _LOGIC)
    kept = _jscpd(tmp_path, [("src/a.py", 2, "src/b.py", 2, 12)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for jscpd small code inside doc span is: Low.
def test_jscpd_small_code_inside_doc_span_is_low(tmp_path):
    doc = "".join(f"     * Documentation line {i}.\n" for i in range(8))
    body = ("    public int check(int value) {\n"
            "        int result = value * 2;\n"
            "        result = result + offset;\n"
            "        result = result - margin;\n"
            "        log(result);\n"
            "        return result;\n"
            "    }\n")
    _write(tmp_path, "src/A.java",
           "class A {\n    /**\n" + doc + "     */\n" + body + "}\n")
    _write(tmp_path, "src/B.java",
           "class B {\n    /**\n" + doc + "     */\n" + body + "}\n")
    findings = _jscpd(tmp_path, [("src/A.java", 2, "src/B.java", 2, 16)])
    assert len(findings) == 1 and findings[0].severity == "Low"


# Expected classification for jscpd shape similarity clone: excluded.
def test_jscpd_shape_similarity_clone_dropped(tmp_path):
    a = ("    for (Item item : items) {\n"
         "        if (item.isReady()) {\n"
         "            total += item.price();\n"
         "            count++;\n"
         "        }\n"
         "    }\n"
         "    return total;\n"
         "    audit(alpha);\n"
         "    audit(beta);\n"
         "    audit(gamma);\n"
         "    audit(delta);\n"
         "    audit(epsilon);\n")
    b = ("    for (Entry entry : entries) {\n"
         "        if (entry.isReady()) {\n"
         "            sum += entry.weight();\n"
         "            seen++;\n"
         "        }\n"
         "    }\n"
         "    return sum;\n"
         "    trace(one);\n"
         "    trace(two);\n"
         "    trace(three);\n"
         "    trace(four);\n"
         "    trace(five);\n")
    _write(tmp_path, "src/A.java", a)
    _write(tmp_path, "src/B.java", b)
    assert _jscpd(tmp_path, [("src/A.java", 1, "src/B.java", 1, 12)]) == []


# Check that jscpd contained fragment deduped.
def test_jscpd_contained_fragment_deduped(tmp_path):
    body = "".join(f"value = step_{i}(value)\n" for i in range(30))
    _write(tmp_path, "src/a.py", body)
    _write(tmp_path, "src/b.py", body)
    findings = _jscpd(tmp_path, [
        ("src/a.py", 1, "src/b.py", 1, 25),
        ("src/a.py", 5, "src/b.py", 5, 6),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


# Check that jscpd build script boilerplate capped.
def test_jscpd_build_script_boilerplate_capped(tmp_path):
    body = "".join(f"const step{i} = require('step-{i}');\n"
                   for i in range(12))
    _write(tmp_path, "lib/build-a.js", body)
    _write(tmp_path, "lib/build-b.js", body)
    findings = _jscpd(tmp_path,
                      [("lib/build-a.js", 1, "lib/build-b.js", 1, 12)])
    assert len(findings) == 1 and findings[0].severity == "Low"
    assert "build-script" in findings[0].message
    _write(tmp_path, "src/a.js", body)
    _write(tmp_path, "src/b.js", body)
    kept = _jscpd(tmp_path, [("src/a.js", 1, "src/b.js", 1, 12)])
    assert kept[0].severity == "Medium"


# Check that jscpd claimed lines clamped to file.
def test_jscpd_claimed_lines_clamped_to_file(tmp_path):
    body = "".join(f"value = step_{i}(value)\n" for i in range(12))
    _write(tmp_path, "src/a.py", body)
    _write(tmp_path, "src/b.py", body)
    findings = _jscpd(tmp_path, [("src/a.py", 1, "src/b.py", 1, 100)])
    assert len(findings) == 1
    assert "(12 lines)" in findings[0].message


# --------------------------------------------------------------- lizard

# Check that lizard iife wrapper capped named kept.
def test_lizard_iife_wrapper_capped_named_kept(tmp_path):
    _write(tmp_path, "lib.js",
           ";(function() {\n  function inner() {}\n})();\n")
    findings = _lizard(tmp_path, "lib.js", 28, func="(anonymous)", line=1)
    assert len(findings) == 1 and findings[0].severity == "Low"
    assert "IIFE" in findings[0].message

    _write(tmp_path, "src/work.js",
           "function work(items) {\n  return items.length;\n}\n")
    kept = _lizard(tmp_path, "src/work.js", 28, func="work", line=1)
    assert kept[0].severity == "Medium"

    _write(tmp_path, "perf/perf.js",
           "function bench(items) {\n  return items.length;\n}\n")
    capped = _lizard(tmp_path, "perf/perf.js", 28, func="bench", line=1)
    assert capped[0].severity == "Low"


# -------------------------------------------------------------- semgrep

# Check that semgrep ruby mechanisms.
def test_semgrep_ruby_mechanisms(tmp_path):
    rule = ("ruby.lang.security.model-attributes-attr-accessible."
            "model-attributes-attr-accessible")
    _write(tmp_path, "lib/body.rb",
           "class DirectoryBody < Struct.new(:root, :path)\nend\n")
    assert _semgrep(tmp_path, "lib/body.rb", rule,
                    severity="ERROR", line=1) == []
    _write(tmp_path, "app/models/user.rb",
           "class User < ApplicationRecord\nend\n")
    kept = _semgrep(tmp_path, "app/models/user.rb", rule,
                    severity="ERROR", line=1)
    assert len(kept) == 1 and kept[0].severity == "Critical"

    csrf = "ruby.lang.security.missing-csrf-protection.missing-csrf-protection"
    _write(tmp_path, "test.rb",
           "class TestController < ActionController::Base\nend\n")
    assert _semgrep(tmp_path, "test.rb", csrf,
                    severity="ERROR", line=1) == []
    _write(tmp_path, "app/controllers/items_controller.rb",
           "class ItemsController < ActionController::Base\n"
           "  def create; end\nend\n"
           "Rails.application.routes.draw do\n"
           "  post '/items', to: 'items#create'\nend\n")
    kept = _semgrep(tmp_path, "app/controllers/items_controller.rb",
                    csrf, severity="ERROR", line=1)
    assert len(kept) == 1 and kept[0].severity == "Critical"

    template = ("ruby.rails.security.audit.xss.manual-template-creation."
                "manual-template-creation")
    _write(tmp_path, "lib/show.rb",
           "TEMPLATE = ERB.new(<<~'HTML')\n  <p><%= h(name) %></p>\nHTML\n"
           "@template = ERB.new(TEMPLATE)\n"
           "dynamic = ERB.new(params[:template])\n")
    assert _semgrep(tmp_path, "lib/show.rb", template, line=1) == []
    assert _semgrep(tmp_path, "lib/show.rb", template, line=4) == []
    kept = _semgrep(tmp_path, "lib/show.rb", template, line=5)
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Check that semgrep go mechanisms.
def test_semgrep_go_mechanisms(tmp_path):
    clean = "go.lang.security.filepath-clean-misuse.filepath-clean-misuse"
    _write(tmp_path, "middleware/clean.go",
           "package middleware\n\n"
           "func clean(routePath string) string {\n"
           "    return path.Clean(routePath)\n}\n")
    assert _semgrep(tmp_path, "middleware/clean.go", clean,
                    severity="ERROR", line=4) == []
    _write(tmp_path, "files/serve.go",
           "package files\n\n"
           "func serve(name string) {\n"
           "    cleaned := filepath.Clean(name)\n"
           "    os.Open(cleaned)\n}\n")
    kept = _semgrep(tmp_path, "files/serve.go", clean,
                    severity="ERROR", line=4)
    assert len(kept) == 1 and kept[0].severity == "Critical"

    redirect = "go.lang.security.injection.open-redirect.open-redirect"
    _write(tmp_path, "middleware/profiler.go",
           "package middleware\n\n"
           "func handler(w http.ResponseWriter, r *http.Request) {\n"
           "    http.Redirect(w, r, r.RequestURI+\"/pprof/\", 301)\n"
           "    target := r.URL.Query().Get(\"next\")\n"
           "    http.Redirect(w, r, target, 302)\n}\n")
    assert _semgrep(tmp_path, "middleware/profiler.go", redirect,
                    line=4) == []
    kept = _semgrep(tmp_path, "middleware/profiler.go", redirect, line=6)
    assert len(kept) == 1 and kept[0].severity == "Medium"

    _write(tmp_path, "middleware/strip.go",
           "package middleware\n\n"
           "func strip(w http.ResponseWriter, r *http.Request) {\n"
           "    path := r.URL.Path\n"
           "    path = strings.ReplaceAll(path, \"\\\\\", \"/\")\n"
           "    path = \"/\" + strings.TrimLeft(path, \"/\")\n"
           "    http.Redirect(w, r, path, 301)\n}\n")
    assert _semgrep(tmp_path, "middleware/strip.go", redirect,
                    line=7) == []


# Check that semgrep go direct write static and dedup.
def test_semgrep_go_direct_write_static_and_dedup(tmp_path):
    write_rule = ("go.lang.security.audit.xss."
                  "no-direct-write-to-responsewriter."
                  "no-direct-write-to-responsewriter")
    printf_rule = ("go.lang.security.audit.xss."
                   "no-printf-in-responsewriter."
                   "no-printf-in-responsewriter")
    _write(tmp_path, "mux.go",
           "package mux\n\n"
           "func handler(w http.ResponseWriter, r *http.Request) {\n"
           "    w.Write(nil)\n"
           "    w.Write([]byte(fmt.Sprintf(\"all done.\\n\")))\n"
           "    w.Write([]byte(fmt.Sprintf(\"took %v\", processTime)))\n"
           "    w.Write([]byte(fmt.Sprintf(\"count %d\", count)))\n"
           "    w.Write([]byte(fmt.Sprintf(\"hi %s\", r.URL.Query().Get(\"name\"))))\n"
           "}\n")
    for line in (4, 5, 6, 7):
        assert _semgrep(tmp_path, "mux.go", write_rule, line=line) == [], line
    # Reflected user data: one finding, not the write+printf pair.
    findings = _semgrep_many(tmp_path, [
        ("mux.go", write_rule, "WARNING", 8),
        ("mux.go", printf_rule, "WARNING", 8),
    ])
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert findings[0].rule_id == "unescaped-response-write"


# Check that semgrep JS mechanisms.
def test_semgrep_js_mechanisms(tmp_path):
    server = ("problem-based-packs.insecure-transport.js-node."
              "using-http-server.using-http-server")
    _write(tmp_path, "tests/client.test.js",
           "const req = http.request({ port });\n"
           "const server = http.createServer(handler);\n")
    assert _semgrep(tmp_path, "tests/client.test.js", server,
                    line=1) == []
    kept = _semgrep(tmp_path, "tests/client.test.js", server, line=2)
    assert len(kept) == 1

    raw_html = "javascript.browser.security.raw-html-concat.raw-html-concat"
    _write(tmp_path, "perf/asset/ui.js",
           "location.href =\n"
           "  location.href.split('?')[0] + '?' + query;\n"
           "el.innerHTML = '<b>' + name + '</b>';\n")
    assert _semgrep(tmp_path, "perf/asset/ui.js", raw_html, line=2) == []
    kept = _semgrep(tmp_path, "perf/asset/ui.js", raw_html, line=3)
    assert len(kept) == 1 and kept[0].severity == "Low"  # perf context

    regexp = ("javascript.lang.security.audit.detect-non-literal-regexp."
              "detect-non-literal-regexp")
    _write(tmp_path, "perf/perf.js",
           "var reSpecialChars = /[.*+?^${}()|[\\]\\\\]/g;\n"
           "result.replace(RegExp(extension.replace(reSpecialChars, "
           "'\\\\$&') + '$'), '');\n"
           "var pattern = new RegExp(userInput);\n")
    assert _semgrep(tmp_path, "perf/perf.js", regexp, line=2) == []
    kept = _semgrep(tmp_path, "perf/perf.js", regexp, line=3)
    assert len(kept) == 1

    traversal = ("javascript.lang.security.audit.path-traversal."
                 "path-join-resolve-traversal.path-join-resolve-traversal")
    _write(tmp_path, "lib/build-doc.js",
           "const target = process.argv[2];\n"
           "const out = path.join(target, name + '.js');\n")
    assert _semgrep(tmp_path, "lib/build-doc.js", traversal, line=2) == []
    _write(tmp_path, "lib/server.js",
           "const out = path.join(baseDir, req.query.name);\n")
    kept = _semgrep(tmp_path, "lib/server.js", traversal, line=1)
    assert len(kept) == 1 and kept[0].severity == "Medium"

    fmt = ("javascript.lang.security.audit.unsafe-formatstring."
           "unsafe-formatstring")
    _write(tmp_path, "examples/h2c.js",
           "console.log(headers, body);\n"
           "console.log(userFormat, value);\n")
    assert _semgrep(tmp_path, "examples/h2c.js", fmt, line=1) == []
    kept = _semgrep(tmp_path, "examples/h2c.js", fmt, line=2)
    assert len(kept) == 1


# Check that semgrep python mechanisms.
def test_semgrep_python_mechanisms(tmp_path):
    jinja = ("python.flask.security.xss.audit.direct-use-of-jinja2."
             "direct-use-of-jinja2")
    _write(tmp_path, "templating.py",
           "self.env = jinja2.Environment(loader=loader, "
           "autoescape=jinja2.select_autoescape())\n"
           "unsafe = jinja2.Environment(autoescape=False)\n")
    capped = _semgrep(tmp_path, "templating.py", jinja, line=1)
    assert len(capped) == 1 and capped[0].severity == "Low"
    kept = _semgrep(tmp_path, "templating.py", jinja, line=2)
    assert kept[0].severity == "Medium"

    eval_rule = "python.lang.security.audit.eval-detected.eval-detected"
    _write(tmp_path, "make.py",
           "bytecode = compile(script, '<generated>', 'exec')\n"
           "eval(bytecode, globs, locs)\n"
           "eval(user_input)\n")
    capped = _semgrep(tmp_path, "make.py", eval_rule, line=2)
    assert len(capped) == 1 and capped[0].severity == "Low"
    kept = _semgrep(tmp_path, "make.py", eval_rule, line=3)
    assert kept[0].severity == "Medium"

    import_rule = ("python.lang.security.audit.non-literal-import."
                   "non-literal-import")
    _write(tmp_path, "pkg/__init__.py",
           "def load(name):\n"
           "    if name in _LAZY_SUBMODULES:\n"
           "        mod = importlib.import_module(f'.{name}', __name__)\n"
           "    return importlib.import_module(user_name)\n")
    assert _semgrep(tmp_path, "pkg/__init__.py", import_rule, line=3) == []
    kept = _semgrep(tmp_path, "pkg/__init__.py", import_rule, line=4)
    assert len(kept) == 1 and kept[0].severity == "Medium"

    uv = ("package_managers.uv.uv-missing-dependency-cooldown."
          "uv-missing-dependency-cooldown")
    _write(tmp_path, "pyproject.toml",
           "[tool.uv]\nexclude-newer = \"7 days\"\n")
    assert _semgrep(tmp_path, "pyproject.toml", uv, line=1) == []
    _write(tmp_path, "other/pyproject.toml", "[tool.uv]\n")
    capped = _semgrep(tmp_path, "other/pyproject.toml", uv, line=1)
    assert len(capped) == 1 and capped[0].severity == "Low"


# Check that semgrep csharp java mechanisms.
def test_semgrep_csharp_java_mechanisms(tmp_path):
    span = ("csharp.lang.security.memory.memory-marshal-create-span."
            "memory-marshal-create-span")
    _write(tmp_path, "src/InlineArray.cs",
           "public Span<object> AsSpan(int count) {\n"
           "    if (count < 0 || count > 3) throw new ArgumentException();\n"
           "    return MemoryMarshal.CreateSpan(ref Object1, count);\n"
           "}\n"
           "public Span<object> Unsafe(int count) {\n"
           "    return MemoryMarshal.CreateSpan(ref Object1, count);\n"
           "}\n")
    assert _semgrep(tmp_path, "src/InlineArray.cs", span, line=3) == []
    kept = _semgrep(tmp_path, "src/InlineArray.cs", span, line=6)
    assert len(kept) == 1 and kept[0].severity == "Medium"

    reflection = ("java.lang.security.audit.unsafe-reflection."
                  "unsafe-reflection")
    _write(tmp_path, "src/VersionUtil.java",
           "class VersionUtil {\n"
           "    void load(Class<?> cls, String userClass) throws Exception {\n"
           "        String versionInfoClassName = cls.getPackage().getName()"
           " + \".PackageVersion\";\n"
           "        Class<?> vClass = Class.forName(versionInfoClassName,"
           " true, cls.getClassLoader());\n"
           "        Class<?> other = Class.forName(userClass);\n"
           "    }\n}\n")
    assert _semgrep(tmp_path, "src/VersionUtil.java", reflection,
                    line=4) == []
    kept = _semgrep(tmp_path, "src/VersionUtil.java", reflection, line=5)
    assert len(kept) == 1 and kept[0].severity == "Medium"

    combine = ("csharp.lang.security.filesystem.unsafe-path-combine."
               "unsafe-path-combine")
    _write(tmp_path, "test/Cases.cs",
           "return File.ReadLines(Path.Combine(CasesPath, filename));\n")
    assert _semgrep(tmp_path, "test/Cases.cs", combine, line=1) == []
    _write(tmp_path, "src/Files.cs",
           "return File.ReadLines(Path.Combine(basePath, userName));\n")
    kept = _semgrep(tmp_path, "src/Files.cs", combine, line=1)
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for gitleaks docs sample localhost: excluded.
def test_gitleaks_docs_sample_localhost_dropped(tmp_path):
    value = "A" * 24
    _write(tmp_path, "src/Config/README.md",
           "Sample config for a local server:\n"
           "{\n"
           f'  "apiKey": "{value}",\n'
           '  "serverUrl": "http://localhost:5341"\n'
           "}\n")
    raw = json.dumps([{
        "RuleID": "generic-api-key",
        "File": str(tmp_path / "src/Config/README.md"),
        "StartLine": 3, "Description": "generic api key",
    }])
    assert normalizer.normalize("gitleaks", raw, tmp_path) == []

    _write(tmp_path, "docs/config.md",
           "Production settings:\n"
           f'SECRET_KEY="{value}"\n')
    raw = json.dumps([{
        "RuleID": "generic-api-key",
        "File": str(tmp_path / "docs/config.md"),
        "StartLine": 2, "Description": "generic api key",
    }])
    kept = normalizer.normalize("gitleaks", raw, tmp_path)
    assert len(kept) == 1 and kept[0].severity == "Low"  # docs cap


# ---------------------------------------------------------------- trivy

# Check that trivy dockerfile dev image caps.
def test_trivy_dockerfile_dev_image_caps(tmp_path):
    _write(tmp_path, "Dockerfile",
           "FROM composer:latest\nRUN composer require lib\n")
    findings = _trivy(tmp_path, [{
        "Target": "Dockerfile",
        "Misconfigurations": [
            {"ID": "DS-0001", "Severity": "MEDIUM", "Title": "latest tag"},
            {"ID": "DS-0002", "Severity": "HIGH", "Title": "root user"},
            {"ID": "DS-0026", "Severity": "LOW", "Title": "no healthcheck"},
        ]}])
    by_id = {f.rule_id: f for f in findings}
    assert set(by_id) == {"DS-0001", "DS-0002"}  # DS-0026 dropped
    assert by_id["DS-0001"].severity == "Low"
    assert by_id["DS-0002"].severity == "Low"
    assert "no CMD/ENTRYPOINT" in by_id["DS-0002"].message

    _write(tmp_path, "service/Dockerfile",
           "FROM python:3.12\nCMD [\"python\", \"app.py\"]\n")
    kept = _trivy(tmp_path, [{
        "Target": "service/Dockerfile",
        "Misconfigurations": [
            {"ID": "DS-0002", "Severity": "HIGH", "Title": "root user"},
            {"ID": "DS-0026", "Severity": "LOW", "Title": "no healthcheck"},
        ]}])
    by_id = {f.rule_id: f for f in kept}
    # Round 4: DS-0002 (root user) is container hardening,
    # capped at Medium even for a service image — still reported.
    assert by_id["DS-0002"].severity == "Medium"
    assert "DS-0026" in by_id


# Check that trivy k8s nested and cross tool dedup.
def test_trivy_k8s_nested_and_cross_tool_dedup(tmp_path):
    _write(tmp_path, "k8s/pod.yaml", "spec:\n  containers: []\n")
    findings = _trivy(tmp_path, [{
        "Target": "k8s/pod.yaml",
        "Misconfigurations": [
            {"ID": "KSV-0003", "Severity": "LOW", "Title": "drop all"},
            {"ID": "KSV-0004", "Severity": "LOW", "Title": "drop net_raw"},
            {"ID": "KSV-0030", "Severity": "LOW", "Title": "seccomp"},
            {"ID": "KSV-0104", "Severity": "LOW", "Title": "default seccomp"},
            {"ID": "KSV-0012", "Severity": "MEDIUM", "Title": "run as root"},
            {"ID": "KSV-0001", "Severity": "MEDIUM", "Title": "priv esc"},
        ]}])
    rule_ids = [f.rule_id for f in findings]
    assert "KSV-0004" not in rule_ids and "KSV-0003" in rule_ids
    assert "KSV-0104" not in rule_ids and "KSV-0030" in rule_ids

    semgrep_findings = _semgrep_many(tmp_path, [
        ("k8s/pod.yaml",
         "yaml.kubernetes.security.run-as-non-root.run-as-non-root",
         "WARNING", 1),
        ("k8s/pod.yaml",
         "yaml.kubernetes.security.allow-privilege-escalation-"
         "no-securitycontext.allow-privilege-escalation-"
         "no-securitycontext", "WARNING", 2),
    ])
    merged = dedup_findings(findings + semgrep_findings)
    merged_ids = [f.rule_id for f in merged]
    assert merged_ids.count("k8s-run-as-non-root") == 1
    assert merged_ids.count("k8s-allow-privilege-escalation") == 1

    # Same dedup in example context (labels must not differ by tool).
    _write(tmp_path, "example/k8s/pod.yaml", "spec:\n  containers: []\n")
    example_trivy = _trivy(tmp_path, [{
        "Target": "example/k8s/pod.yaml",
        "Misconfigurations": [
            {"ID": "KSV-0012", "Severity": "MEDIUM", "Title": "root"}]}])
    example_semgrep = _semgrep(
        tmp_path, "example/k8s/pod.yaml",
        "yaml.kubernetes.security.run-as-non-root.run-as-non-root",
        line=1)
    merged = dedup_findings(example_trivy + example_semgrep)
    assert len(merged) == 1 and merged[0].severity == "Low"


# Check that trivy advisory alias canonicalised.
def test_trivy_advisory_alias_canonicalised(tmp_path):
    _write(tmp_path, "go.mod",
           "module example/app\n\nrequire example.com/lib v1.0.0\n")
    findings = _trivy(tmp_path, [{
        "Target": "go.mod",
        "Vulnerabilities": [{
            "VulnerabilityID": "GHSA-aaaa-bbbb-cccc",
            "PkgName": "example.com/lib",
            "InstalledVersion": "v1.0.0", "Severity": "HIGH",
            "Title": "bad lib", "FixedVersion": "v1.0.1",
            "References": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-00002"],
        }]}])
    assert len(findings) == 1
    assert findings[0].rule_id == "CVE-2026-00002"

    # The OSV report of the same advisory (named by CVE) dedups
    # with the Trivy report (named by GHSA) to one finding.
    osv_raw = json.dumps({"results": [{
        "source": {"path": str(tmp_path / "go.mod")},
        "packages": [{
            "package": {"name": "example.com/lib", "version": "v1.0.0"},
            "vulnerabilities": [{
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2026-00002"],
                "summary": "bad lib",
                "database_specific": {"severity": "HIGH"},
            }],
            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"],
                        "aliases": ["CVE-2026-00002"],
                        "max_severity": "7.5"}],
        }],
    }]})
    osv_findings = normalizer.normalize("osv", osv_raw, tmp_path)
    assert len(osv_findings) == 1
    assert len(dedup_findings(findings + osv_findings)) == 1


# ------------------------------------------------------- silent failure

# Check that tool failure surfaces as skipped reason.
def test_tool_failure_surfaces_as_skipped_reason(tmp_path):
    failed = tools._run_one(
        sys.executable, ["-c", "import sys; sys.exit(137)"],
        tmp_path, timeout=30)
    assert failed["ok"] is False
    assert failed["returncode"] == 137
    assert "exit code 137" in failed["skipped_reason"]

    # Exit 1 with usable JSON is findings, not failure.
    ok = tools._run_one(
        sys.executable,
        ["-c", "import sys; print('{\"diagnostics\": []}'); sys.exit(1)"],
        tmp_path, timeout=30)
    assert ok["ok"] is True and ok["skipped_reason"] is None


# Check that scanner tool failure warning and skipped entry.
def test_scanner_tool_failure_warning_and_skipped_entry():
    failure = scanner._tool_failure("biome", {
        "ok": False, "returncode": 137,
        "skipped_reason": "failed (exit code 137) — its findings "
                          "are missing from this scan"})
    assert failure is not None
    warning, entry = failure
    assert "Biome" in warning and "137" in warning
    assert entry["check"] == "biome"
    assert "missing from this scan" in entry["reason"]

    # ok=False with no reason at all still surfaces (older runners).
    failure = scanner._tool_failure(
        "biome", {"ok": False, "returncode": 137, "skipped_reason": None})
    assert failure is not None and "137" in failure[0]

    # Timeout surfaces; success and mode-skip do not.
    assert scanner._tool_failure(
        "semgrep", {"ok": False, "skipped_reason": "timeout after 300s"}
    ) is not None
    assert scanner._tool_failure(
        "biome", {"ok": True, "returncode": 1, "skipped_reason": None}
    ) is None
    assert scanner._tool_failure(
        "semgrep", {"ok": False, "mode_skipped": True,
                    "skipped_reason": "not run in this scan mode"}
    ) is None


# Check that biome targets exclude generated input.
def test_biome_targets_exclude_generated_input(tmp_path):
    _write(tmp_path, "src/app.js", "var x = 1;\n")
    _write(tmp_path, "src/site.css", "body { color: red; }\n")
    _write(tmp_path, "dist/bundle.js", "var y = 2;\n")
    _write(tmp_path, "example/App/wwwroot/lib/jquery/jquery.js",
           "var z = 3;\n")
    _write(tmp_path, "example/App/wwwroot/css/site.css",
           "app { color: red; }\n")
    _write(tmp_path, "src/app.min.js", "var w = 4;\n")
    _write(tmp_path, "README.md", "# hi\n")
    targets = tools._biome_targets(tmp_path)
    assert "src/app.js" in targets
    assert "src/site.css" in targets
    assert "example/App/wwwroot/css/site.css" in targets
    assert not any("dist/" in t or "wwwroot/lib" in t
                   or ".min." in t or t.endswith(".md")
                   for t in targets)


# ------------------------------------------------- phase 2b residuals

# Preserve each clone span when constructing the synthetic duplication report.
# Called by test_jscpd_accessor_parity_low_logic_medium,
# test_jscpd_enum_boilerplate_low_logic_medium. Inputs: root, clones. Returns normalize result.
def _jscpd_ends(root, clones):
    """clones: [(first, first_start, first_end, second, second_start,
    second_end)] with each side's real end line, as jscpd reports."""
    raw = json.dumps({"duplicates": [{
        "firstFile": {"name": str(root / first), "start": first_start,
                      "end": first_end},
        "secondFile": {"name": str(root / second),
                       "start": second_start, "end": second_end},
        "lines": min(first_end - first_start,
                     second_end - second_start) + 1,
        "tokens": 50,
    } for first, first_start, first_end,
    second, second_start, second_end in clones]})
    return normalizer.normalize("jscpd", raw, root)


# Expected classification for jscpd header javadoc interface scaffold: excluded.
def test_jscpd_header_javadoc_interface_scaffold_dropped(tmp_path):
    header = "".join(f"// License line {i} of the shared header.\n"
                     for i in range(12))
    _write(tmp_path, "src/A.cs",
           header + "using System;\nusing System.IO;\n"
           "namespace App;\nclass Alpha { }\n")
    _write(tmp_path, "src/B.cs",
           header + "using System;\nusing System.IO;\n"
           "namespace App;\nclass Beta { }\n")
    # Header/usings/namespace only: 0 identical code lines, drop
    # even though the span is almost entirely identical.
    assert _jscpd_ends(tmp_path, [("src/A.cs", 1, 16,
                                   "src/B.cs", 1, 16)]) == []

    javadoc = "".join(f"     * Shared documentation line {i}.\n"
                      for i in range(9))
    _write(tmp_path, "src/A.java",
           "class A {\n    /**\n" + javadoc + "     */\n"
           "    public String name() { return alpha; }\n}\n")
    _write(tmp_path, "src/B.java",
           "class B {\n    /**\n" + javadoc + "     */\n"
           "    public String name() { return beta; }\n}\n")
    assert _jscpd_ends(tmp_path, [("src/A.java", 2, 13,
                                   "src/B.java", 2, 13)]) == []

    # Interface signature vs mandated implementation: parameter
    # lines are declaration, not duplicated logic.
    _write(tmp_path, "src/IListener.cs",
           "interface IListener\n{\n    void OnFailed(\n"
           "        object sender,\n        FailureKind kind,\n"
           "        string message,\n        Exception? error);\n}\n")
    _write(tmp_path, "src/Listener.cs",
           "class Listener\n{\n    public void OnFailed(\n"
           "        object sender,\n        FailureKind kind,\n"
           "        string message,\n        Exception? error)\n"
           "    {\n        Log(message);\n    }\n}\n")
    assert _jscpd_ends(tmp_path, [("src/IListener.cs", 3, 7,
                                   "src/Listener.cs", 3, 7)]) == []

    # Mirrored signature + near-identical body stays Low.
    _write(tmp_path, "src/WidenA.cs",
           "namespace App.Rendering;\n\nstatic class WidenExtensions\n{\n"
           "    public static Size Widen(this Size size, int amount)\n"
           "    {\n        return new(size.Width + amount);\n")
    _write(tmp_path, "src/WidenB.cs",
           "namespace App.Other;\n\nstatic class WidenExtensions\n{\n"
           "    public static Size Widen(this Size size, int amount)\n"
           "    {\n        return new Size(size.Width + amount);\n")
    kept = _jscpd_ends(tmp_path, [("src/WidenA.cs", 1, 7,
                                   "src/WidenB.cs", 1, 7)])
    assert len(kept) == 1 and kept[0].severity == "Low"


# Expected classification for jscpd renamed variable logic kept: Medium.
def test_jscpd_renamed_variable_logic_kept_medium(tmp_path):
    body_a = (
        "        if (alpha == null) throw new ArgumentNullException(nameof(alpha));\n"
        "        if (apply == null)\n"
        "            throw new ArgumentNullException(nameof(apply));\n"
        "        return input =>\n"
        "        {\n"
        "            var firstResult = parse(input);\n"
        "            if (!firstResult.HasValue)\n"
        "                return firstResult;\n"
        "            var result = firstResult.Value;\n"
        "            var remainder = firstResult.Remainder;\n"
        "            var nextResult = combine(remainder);\n"
        "            while (nextResult.HasValue || remainder != nextResult.Remainder)\n"
        "            {\n"
        "                if (!nextResult.HasValue)\n"
        "                    return TokenResult.CastEmpty(nextResult);\n"
        "                var operandResult = parse(nextResult.Remainder);\n"
        "                remainder = operandResult.Remainder;\n"
        "            }\n"
        "            return result;\n"
        "        };\n")
    body_b = (body_a.replace("alpha", "beta").replace("parse", "read")
              .replace("firstResult", "headResult")
              .replace("combine", "join")
              .replace("nextResult", "tailResult")
              .replace("operandResult", "itemResult"))
    _write(tmp_path, "src/A.cs", body_a)
    _write(tmp_path, "src/B.cs", body_b)
    findings = _jscpd_ends(tmp_path, [("src/A.cs", 1, 20,
                                       "src/B.cs", 1, 20)])
    assert len(findings) == 1 and findings[0].severity == "Medium"

    # Generic shape with different member names/literals drops:
    # <=2 identical boilerplate lines at low token similarity.
    _write(tmp_path, "src/C.java",
           "    for (Item item : items) {\n"
           "        if (item.isReady()) {\n"
           "            total += item.price();\n"
           "        }\n"
           "    }\n"
           "    return total;\n")
    _write(tmp_path, "src/D.java",
           "    for (Entry entry : entries) {\n"
           "        if (entry.isActive()) {\n"
           "            sum += entry.weight();\n"
           "        }\n"
           "    }\n"
           "    return sum;\n")
    assert _jscpd_ends(tmp_path, [("src/C.java", 1, 6,
                                   "src/D.java", 1, 6)]) == []

    # >=8 identical substantive lines never drop, at Medium.
    logic = "".join(f"    value = step_{i}(value) + offset_{i}\n"
                    for i in range(9))
    _write(tmp_path, "src/a.py", logic)
    _write(tmp_path, "src/b.py", logic)
    kept = _jscpd_ends(tmp_path, [("src/a.py", 1, 9,
                                   "src/b.py", 1, 9)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Check that jscpd contained cluster deduped neighbour kept.
def test_jscpd_contained_cluster_deduped_neighbour_kept(tmp_path):
    body = "".join(f"value = step_{i}(value)\n" for i in range(30))
    _write(tmp_path, "src/a.py", body)
    _write(tmp_path, "src/b.py", body)
    other = "".join(f"total = add_{i}(total)\n" for i in range(12))
    _write(tmp_path, "src/c.py", other)
    _write(tmp_path, "src/d.py", other)
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 30, "src/b.py", 1, 30),
        ("src/a.py", 5, 12, "src/b.py", 5, 12),   # contained fragment
        ("src/c.py", 1, 12, "src/d.py", 1, 12),   # distinct neighbour
    ])
    assert len(findings) == 2, findings
    assert {f.file for f in findings} == {"src/a.py", "src/c.py"}


# Expected classification for jscpd accessor parity low logic: Medium.
def test_jscpd_accessor_parity_low_logic_medium(tmp_path):
    enum_a = (
        "public enum Alpha {\n"
        "    X(1), Y(2);\n"
        "    private final int mask;\n"
        "    Alpha(int mask) { this.mask = mask; }\n"
        "    public int mask() { return mask; }\n"
        "    public boolean enabled(int flags) { return (flags & mask) != 0; }\n"
        "    public int bit() { return 1 << mask; }\n"
        "    public String label() { return name(); }\n"
        "}\n")
    _write(tmp_path, "src/Alpha.java", enum_a)
    _write(tmp_path, "src/Beta.java", enum_a.replace("Alpha", "Beta"))
    findings = _jscpd_ends(tmp_path, [("src/Alpha.java", 1, 9,
                                       "src/Beta.java", 1, 9)])
    assert len(findings) == 1 and findings[0].severity == "Low"

    # Six identical logic lines inside a documented span: Medium.
    doc = "".join(f"     * Behaviour line {i}.\n" for i in range(1))
    body = ("    public int check(int value) {\n"
            "        int result = value * 2;\n"
            "        result = result + offset;\n"
            "        result = result - margin;\n"
            "        result = clamp(result);\n"
            "        result = result + bonus;\n"
            "        log(result);\n"
            "        return result;\n"
            "    }\n")
    _write(tmp_path, "src/E.java",
           "class E {\n    /**\n" + doc + "     */\n" + body + "}\n")
    _write(tmp_path, "src/F.java",
           "class F {\n    /**\n" + doc + "     */\n" + body + "}\n")
    kept = _jscpd_ends(tmp_path, [("src/E.java", 5, 13,
                                   "src/F.java", 5, 13)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Check that fixture data paths both directions.
def test_fixture_data_paths_both_directions():
    fixture_data = [
        "test/cgi/assets/folder/test.js",
        "test/cgi/assets/stylesheets/app.css",
        "src/test/resources/data/fuzz.json",
        "src/test/resources/test_0xA0.json",
        "tests/fixtures/cases.json",
        "testdata/input.txt",
        "test/assets/helper.js",
    ]
    not_fixture_data = [
        "src/app.js",
        "src/main/resources/app.json",   # production config
        "test/test_app.py",              # test source
        "src/test/java/FooTest.java",    # test source
        "fixtures/test_helper.py",       # test source in fixtures/
        "examples/demo.js",
        "src/test/helper.js",            # test code, not data/assets
    ]
    for path in fixture_data:
        assert normalizer.is_fixture_data_path(path), path
    for path in not_fixture_data:
        assert not normalizer.is_fixture_data_path(path), path


# Check that syntax canonical dedup across tools.
def test_syntax_canonical_dedup_across_tools(tmp_path):
    _write(tmp_path, "src/app.js", "function broken( {\n")
    biome = _biome(tmp_path, [("src/app.js", "parse", "error", 1)])
    assert len(biome) == 1 and biome[0].rule_id == "SYNTAX"
    from codescope.models import Finding
    own = Finding(
        tool="codescope", rule_id="SYNTAX", category="error",
        severity="Critical", file="src/app.js", line=1, col=0,
        message=normalizer.syntax_message(
            "src/app.js", 1, "SyntaxError at line 1: invalid syntax"),
        fix="Fix the syntax error so the file parses.")
    # Same file:line from two tools merges to one; the own-rules
    # report (higher dedup priority) wins.
    merged = dedup_findings(biome + [own])
    assert len(merged) == 1 and merged[0].tool == "codescope"
    # A different line is a different finding.
    other = _biome(tmp_path, [("src/app.js", "parse", "error", 4)])
    assert len(dedup_findings(biome + other)) == 2


# Called by test_advisory_ghsa_cve_alias_merge, test_advisory_title_fallback_merge. Inputs: root,
# ids, aliases, summary, fixed. Returns normalize result.
def _osv_advisory(root, ids, aliases, summary, fixed="1.0.1"):
    raw = json.dumps({"results": [{
        "source": {"path": str(root / "go.mod")},
        "packages": [{
            "package": {"name": "example.com/lib", "version": "1.0.0"},
            "vulnerabilities": [{
                "id": ids[0], "aliases": aliases, "summary": summary,
                "database_specific": {"severity": "HIGH"},
                "affected": [{"ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"fixed": fixed}]}]}],
            }],
            "groups": [{"ids": ids, "aliases": aliases,
                        "max_severity": "7.5"}],
        }],
    }]})
    return normalizer.normalize("osv", raw, root)


# Called by test_advisory_ghsa_cve_alias_merge, test_advisory_title_fallback_merge. Inputs: root,
# vuln_id, title, fixed. Returns _trivy result.
def _trivy_advisory(root, vuln_id, title, fixed="1.0.1"):
    return _trivy(root, [{
        "Target": "go.mod",
        "Vulnerabilities": [{
            "VulnerabilityID": vuln_id,
            "PkgName": "example.com/lib",
            "InstalledVersion": "1.0.0", "Severity": "HIGH",
            "Title": title, "FixedVersion": fixed,
        }]}])


# Check that advisory ghsa cve alias merge.
def test_advisory_ghsa_cve_alias_merge(tmp_path):
    _write(tmp_path, "go.mod",
           "module example/app\n\nrequire example.com/lib v1.0.0\n")
    # Trivy names the GHSA with NO CVE anywhere in its record;
    # OSV names the CVE and lists the GHSA as an alias.
    trivy = _trivy_advisory(
        tmp_path, "GHSA-aaaa-bbbb-cccc",
        "lib has an IP spoofing vulnerability in middleware.RealIP")
    osv = _osv_advisory(
        tmp_path, ["GO-2026-0001", "GHSA-aaaa-bbbb-cccc"],
        ["CVE-2026-00002", "GHSA-aaaa-bbbb-cccc"],
        "lib has an IP spoofing vulnerability in middleware.RealIP")
    assert trivy[0].rule_id == "GHSA-AAAA-BBBB-CCCC"
    assert osv[0].rule_id == "CVE-2026-00002"
    merged = normalizer.merge_advisory_findings(trivy + osv)
    assert len(merged) == 1
    assert merged[0].rule_id == "CVE-2026-00002"
    assert "GHSA-AAAA-BBBB-CCCC" in merged[0].fix

    # Distinct advisories for the same package/version/manifest
    # must NOT merge, even with the same fixed version.
    other = _osv_advisory(
        tmp_path, ["GO-2026-0009"], ["CVE-2026-00009"],
        "lib allows directory traversal in static file serving")
    assert len(normalizer.merge_advisory_findings(trivy + other)) == 2


# Check that advisory title fallback merge.
def test_advisory_title_fallback_merge(tmp_path):
    _write(tmp_path, "go.mod",
           "module example/app\n\nrequire example.com/lib v1.0.0\n")
    # Neither record carries the other's id: same package,
    # version, manifest and fixed version + same title merges.
    trivy = _trivy_advisory(
        tmp_path, "GHSA-aaaa-bbbb-cccc",
        "lib has an IP spoofing vulnerability in middleware.RealIP")
    osv = _osv_advisory(
        tmp_path, ["CVE-2026-00002"], [],
        "IP spoofing vulnerability in middleware.RealIP of lib")
    assert len(normalizer.merge_advisory_findings(trivy + osv)) == 1
    # Same package/version/fixed but a different advisory title
    # stays two findings.
    distinct = _osv_advisory(
        tmp_path, ["CVE-2026-00009"], [],
        "lib allows directory traversal in static file serving")
    assert len(normalizer.merge_advisory_findings(
        trivy + distinct)) == 2


# Check that trivy remote failure offline fallback.
def test_trivy_remote_failure_offline_fallback(tmp_path, monkeypatch):
    calls = []

    # Called by local test harness. Inputs: binary, args, root, timeout, handle. Returns mapping.
    def fake_run_one(binary, args, root, timeout, handle=None):
        calls.append(args)
        if "--offline-scan" in args:
            return {"ok": True, "returncode": 0,
                    "stdout": '{"Results": []}', "stderr": "",
                    "elapsed": 1.0, "skipped_reason": None}
        return {"ok": False, "returncode": 1, "stdout": "",
                "stderr": "FATAL Error remote Maven repository "
                          "returned 429 Too Many Requests for "
                          "https://repo.example.invalid/lib.pom",
                "elapsed": 2.0,
                "skipped_reason": "failed (exit code 1)"}

    monkeypatch.setattr(tools, "_resolve_binary", lambda key: "trivy")
    monkeypatch.setattr(tools, "trivy_db_info", lambda: None)
    monkeypatch.setattr(tools, "_run_one", fake_run_one)
    result = tools._run_trivy(tmp_path, 300, None)
    assert result["ok"] is True
    assert len(calls) == 2 and "--offline-scan" in calls[1]
    assert "offline" in result["trivy_offline_fallback"]

    # A non-remote failure does not retry offline.
    calls.clear()

    # Called by local test harness. Inputs: binary, args, root, timeout, handle. Returns mapping.
    def fake_crash(binary, args, root, timeout, handle=None):
        calls.append(args)
        return {"ok": False, "returncode": 1, "stdout": "",
                "stderr": "FATAL invalid config file",
                "elapsed": 0.1, "skipped_reason": "failed (exit code 1)"}

    monkeypatch.setattr(tools, "_run_one", fake_crash)
    result = tools._run_trivy(tmp_path, 300, None)
    assert result["ok"] is False and len(calls) == 1
    assert "trivy_offline_fallback" not in result


# Check that biome chunks size aware.
def test_biome_chunks_size_aware():
    targets = ["a.js", "big.js", "b.js", "c.js"]
    sizes = {"a.js": 1000, "big.js": 600_000, "b.js": 1000,
             "c.js": 1000}
    chunks = tools._biome_chunks(targets, sizes)
    # The oversized file runs alone; small files pack together.
    assert ["big.js"] in chunks
    assert chunks[0] == ["a.js"]
    assert chunks[-1] == ["b.js", "c.js"]
    # File-count budget also applies.
    many = [f"f{i}.js" for i in range(250)]
    chunks = tools._biome_chunks(many, {t: 10 for t in many})
    assert all(len(chunk) <= tools._BIOME_CHUNK_FILES
               for chunk in chunks)
    assert [t for chunk in chunks for t in chunk] == many


# Check that biome failed file skipped others survive.
def test_biome_failed_file_skipped_others_survive(tmp_path, monkeypatch):
    _write(tmp_path, "src/good.js", "var x = 1;\n")
    _write(tmp_path, "src/bad.js", "var y = 2;\n")
    monkeypatch.setattr(
        tools, "_biome_targets",
        lambda root: ["src/bad.js", "src/good.js"])

    # Called by local test harness. Inputs: binary, args, root, timeout, handle. Returns mapping.
    def fake_run_one(binary, args, root, timeout, handle=None):
        if "src/bad.js" in args:
            return {"ok": False, "returncode": None, "stdout": "",
                    "stderr": "", "elapsed": 0.1,
                    "skipped_reason": "timeout after 60s"}
        return {"ok": True, "returncode": 1,
                "stdout": json.dumps({"diagnostics": [{
                    "severity": "error", "message": "lint hit",
                    "category": "lint/correctness/noUnusedVariables",
                    "location": {"path": "src/good.js",
                                 "start": {"line": 1, "column": 1}}}]}),
                "stderr": "", "elapsed": 0.1, "skipped_reason": None}

    monkeypatch.setattr(tools, "_run_one", fake_run_one)
    result = tools._run_biome("biome", tmp_path, 300)
    assert result["ok"] is True
    assert result["skipped_reason"] is None
    assert "src/bad.js" in result["biome_warning"]
    diagnostics = json.loads(result["stdout"])["diagnostics"]
    assert len(diagnostics) == 1  # good file's findings survive

    # Every file failing is a whole-tool failure, not partial.
    monkeypatch.setattr(
        tools, "_run_one",
        lambda binary, args, root, timeout, handle=None: {
            "ok": False, "returncode": None, "stdout": "",
            "stderr": "", "elapsed": 0.1,
            "skipped_reason": "timeout after 60s"})
    result = tools._run_biome("biome", tmp_path, 300)
    assert result["ok"] is False
    assert "timeout" in result["skipped_reason"]


# Check that vendored own namespace not foreign.
def test_vendored_own_namespace_not_foreign(tmp_path):
    # Project holder dominates; one file's copyright names an
    # upstream contributor but it declares the project's own
    # namespace (adapted project code), another keeps a foreign
    # namespace (vendored copy).
    for i in range(4):
        _write(tmp_path, f"src/Own{i}.cs",
               "// Copyright 2020 Acme Contributors\n"
               f"namespace Acme.Core;\nclass Own{i} {{ }}\n")
    _write(tmp_path, "src/Adapted.cs",
           "// Copyright 2016 Upstream Contributors\n"
           "namespace Acme.Parser;\nclass Adapted { }\n")
    _write(tmp_path, "src/Vendored.cs",
           "// Copyright 2016 Upstream Contributors\n"
           "namespace Upstream.Parser;\nclass Vendored { }\n")
    assert is_vendored(tmp_path, "src/Adapted.cs") is False
    assert is_vendored(tmp_path, "src/Vendored.cs") is True
    assert is_vendored(tmp_path, "src/Own0.cs") is False


# ------------------------------------------- round 3 phase 2c residuals

# Check that biome idiom rules low real bugs keep severity.
def test_biome_idiom_rules_low_real_bugs_keep_severity(tmp_path):
    _write(tmp_path, "lib/a.js",
           "if (value == null) { use(value); }\n"
           "if (value !== value) { use(value); }\n")
    idiom_rules = [
        "lint/suspicious/noDoubleEquals",
        "lint/suspicious/noSelfCompare",
        "lint/complexity/noCommaOperator",
        "lint/suspicious/noFallthroughSwitchClause",
        "lint/suspicious/noControlCharactersInRegex",
        "lint/suspicious/noSparseArray",
    ]
    findings = _biome(tmp_path, [("lib/a.js", rule, "error", 1)
                                 for rule in idiom_rules])
    assert len(findings) == len(idiom_rules)
    assert all(f.severity == "Low" for f in findings), findings
    # Correctness rules that indicate a real bug stay Medium,
    # security stays High: the caps are per-rule, not category.
    findings = _biome(tmp_path, [
        ("lib/a.js", "lint/correctness/noUnusedVariables",
         "error", 1),
        ("lib/a.js", "lint/correctness/noConstantCondition",
         "error", 1),
        ("lib/a.js", "lint/security/noGlobalEval", "error", 1),
    ])
    by_rule = {f.rule_id: f.severity for f in findings}
    assert by_rule["lint/correctness/noUnusedVariables"] == "Medium"
    assert by_rule["lint/correctness/noConstantCondition"] == "Medium"
    assert by_rule["lint/security/noGlobalEval"] == "High"


# Expected classification for biome use before declaration var low tdz: Medium.
def test_biome_use_before_declaration_var_low_tdz_medium(tmp_path):
    # var hoisting: legal, deliberate idiom, Low.
    _write(tmp_path, "lib/a.js",
           "function read() {\n"
           "  return total;\n"
           "  var total = compute();\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "lib/a.js",
        "lint/correctness/noInvalidUseBeforeDeclaration",
        "error", 2)])
    assert len(findings) == 1 and findings[0].severity == "Low"
    # let TDZ: throws ReferenceError, a real bug, Medium kept.
    _write(tmp_path, "lib/b.js",
           "console.log(value);\nlet value = 1;\n")
    findings = _biome(tmp_path, [(
        "lib/b.js",
        "lint/correctness/noInvalidUseBeforeDeclaration",
        "error", 1)])
    assert len(findings) == 1 and findings[0].severity == "Medium"


# Check that biome template curly placeholder dropped defined kept.
def test_biome_template_curly_placeholder_dropped_defined_kept(tmp_path):
    # Undefined placeholder name: deliberate template for a
    # later substitution pass, not a forgotten backtick.
    _write(tmp_path, "lib/build.js",
           "const config = {\n"
           "  entryLink: '<a href=\"${entryHref}\">x</a>',\n"
           "};\n")
    assert _biome(tmp_path, [(
        "lib/build.js", "lint/suspicious/noTemplateCurlyInString",
        "error", 2)]) == []
    # Defined variable mistakenly in a plain string: real bug.
    _write(tmp_path, "lib/app.js",
           "const name = readName();\n"
           "const label = 'hello ${name}';\n")
    findings = _biome(tmp_path, [(
        "lib/app.js", "lint/suspicious/noTemplateCurlyInString",
        "error", 2)])
    assert len(findings) == 1 and findings[0].severity == "Medium"
    # A parameter is a defined variable too.
    _write(tmp_path, "lib/greet.js",
           "function greet(name) {\n"
           "  return 'hello ${name}';\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "lib/greet.js", "lint/suspicious/noTemplateCurlyInString",
        "error", 2)])
    assert len(findings) == 1 and findings[0].severity == "Medium"


# Check that jscpd misanchored cluster reanchors to impl pair.
def test_jscpd_misanchored_cluster_reanchors_to_impl_pair(tmp_path):
    logic = "".join(f"        value = step_{i}(value);\n"
                    for i in range(14))
    _write(tmp_path, "src/ImplB.java",
           "class ImplB {\n" + logic + "}\n")
    _write(tmp_path, "src/ImplC.java",
           "class ImplC {\n" + logic + "}\n")
    # Abstract API file sorts first but shares only Javadoc and
    # one identical line with the implementation region.
    doc = "".join(f"     * Shared documentation line {i}.\n"
                  for i in range(6))
    _write(tmp_path, "src/Api.java",
           "abstract class Api {\n    /**\n" + doc + "     */\n"
           "    abstract Token nextToken();\n"
           "        value = step_7(value);\n"
           "}\n")
    findings = _jscpd_ends(tmp_path, [
        ("src/ImplB.java", 2, 15, "src/ImplC.java", 2, 15),
        ("src/Api.java", 2, 11, "src/ImplC.java", 8, 15),
    ])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
    assert findings[0].file in ("src/ImplB.java", "src/ImplC.java")
    assert "Api.java" not in findings[0].message

    # A substantive alphabetical anchor stays put.
    _write(tmp_path, "src/Alpha.java",
           "class Alpha {\n" + logic + "}\n")
    kept = _jscpd_ends(tmp_path, [
        ("src/Alpha.java", 2, 15, "src/ImplB.java", 2, 15)])
    assert len(kept) == 1 and kept[0].file == "src/Alpha.java"
    assert kept[0].severity == "Medium"


# Expected classification for jscpd enum boilerplate low logic: Medium.
def test_jscpd_enum_boilerplate_low_logic_medium(tmp_path):
    enum_a = (
        "public enum Alpha {\n"
        "    FIRST(false), SECOND(true);\n"
        "    private final boolean _defaultState;\n"
        "    private final int _mask;\n"
        "    private Alpha(boolean defaultState) {\n"
        "        _defaultState = defaultState;\n"
        "        _mask = (1 << ordinal());\n"
        "    }\n"
        "    public boolean enabledByDefault()"
        " { return _defaultState; }\n"
        "    public boolean enabledIn(int flags)"
        " { return (flags & _mask) != 0; }\n"
        "    public int getMask() { return _mask; }\n"
        "}\n")
    _write(tmp_path, "src/Alpha.java", enum_a)
    _write(tmp_path, "src/Beta.java",
           enum_a.replace("Alpha", "Beta")
           .replace("FIRST", "ONE").replace("SECOND", "TWO"))
    findings = _jscpd_ends(tmp_path, [("src/Alpha.java", 1, 12,
                                       "src/Beta.java", 1, 12)])
    assert len(findings) == 1 and findings[0].severity == "Low"

    # The same span made of real logic stays Medium.
    logic = "".join(f"        value = step_{i}(value);\n"
                    for i in range(12))
    _write(tmp_path, "src/WorkA.java",
           "class WorkA {\n" + logic + "}\n")
    _write(tmp_path, "src/WorkB.java",
           "class WorkB {\n" + logic + "}\n")
    kept = _jscpd_ends(tmp_path, [("src/WorkA.java", 2, 13,
                                   "src/WorkB.java", 2, 13)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Expected classification for jscpd scaffold zero identical substance: excluded.
def test_jscpd_scaffold_zero_identical_substance_dropped(tmp_path):
    # Class-header scaffold: implements + serialVersionUID are
    # declaration parity, the rest is differing Javadoc.
    _write(tmp_path, "src/Alpha.java",
           "public class Alpha\n"
           "    implements java.io.Serializable\n"
           "{\n"
           "    private static final long serialVersionUID = 1L;\n"
           "    /** Alpha-specific documentation. */\n"
           "    public static final int LIMIT = 500;\n"
           "}\n")
    _write(tmp_path, "src/Beta.java",
           "public class Beta\n"
           "    implements java.io.Serializable\n"
           "{\n"
           "    private static final long serialVersionUID = 1L;\n"
           "    /** Beta-specific documentation. */\n"
           "    public static final int LIMIT = 900;\n"
           "}\n")
    assert _jscpd_ends(tmp_path, [("src/Alpha.java", 2, 6,
                                   "src/Beta.java", 2, 6)]) == []

    # XML-doc + expression-bodied override parity whose
    # expressions differ: 0 identical substantive lines.
    doc = ("    /// <summary>\n"
           "    /// Serves as a hash function.\n"
           "    /// </summary>\n")
    _write(tmp_path, "src/AlphaToken.cs",
           "class AlphaToken\n{\n" + doc
           + "    public override int GetHashCode()"
             " => AlphaName.GetHashCode();\n"
           + doc
           + "    public override string ToString() => RawAlpha;\n"
           "}\n")
    _write(tmp_path, "src/BetaToken.cs",
           "class BetaToken\n{\n" + doc
           + "    public override int GetHashCode()"
             " => BetaName.GetHashCode();\n"
           + doc
           + "    public override string ToString() => RawBeta;\n"
           "}\n")
    assert _jscpd_ends(tmp_path, [("src/AlphaToken.cs", 3, 12,
                                   "src/BetaToken.cs", 3, 12)]) == []

    # Identical overrides plus identical logic lines are real
    # duplication and stay reported.
    body = "".join(f"        value = Step{i}(value);\n"
                   for i in range(9))
    _write(tmp_path, "src/GammaToken.cs",
           "class GammaToken\n{\n" + doc
           + "    public override int GetHashCode()"
             " => Name.GetHashCode();\n"
           "    int Work(int value)\n    {\n" + body
           + "        return value;\n    }\n}\n")
    _write(tmp_path, "src/DeltaToken.cs",
           "class DeltaToken\n{\n" + doc
           + "    public override int GetHashCode()"
             " => Name.GetHashCode();\n"
           "    int Work(int value)\n    {\n" + body
           + "        return value;\n    }\n}\n")
    kept = _jscpd_ends(tmp_path, [("src/GammaToken.cs", 3, 17,
                                   "src/DeltaToken.cs", 3, 17)])
    assert len(kept) == 1 and kept[0].severity == "Medium"


# Check that jscpd contained cluster actual spans only.
def test_jscpd_contained_cluster_actual_spans_only(tmp_path):
    # Called by test_jscpd_contained_cluster_actual_spans_only. Inputs: tag, count. Returns join
    # result.
    def block(tag, count=12):
        return "".join(f"value = {tag}_{i}(value)\n"
                       for i in range(count))

    # Called by test_jscpd_contained_cluster_actual_spans_only. Inputs: blocks. Returns join
    # result.
    def padded(blocks):
        lines = []
        for start, text in sorted(blocks.items()):
            while len(lines) < start - 1:
                lines.append(f"filler_{len(lines)} = {len(lines)}\n")
            lines.extend(text.splitlines(keepends=True))
        return "".join(lines)

    first, gap = block("alpha"), block("gamma")
    _write(tmp_path, "src/a.py",
           padded({1: first, 50: gap, 100: first}))
    _write(tmp_path, "src/b.py",
           padded({1: first, 50: gap, 100: first}))
    _write(tmp_path, "src/c.py", padded({100: first}))
    _write(tmp_path, "src/d.py", padded({1: first}))
    # One sprawling parent cluster chained through other
    # files from two distant blocks of a.py/b.py; the genuine
    # clone in the gap between them lies inside the min-to-max
    # envelope but inside no span the parent actually
    # occupies, so it must survive.
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/b.py", 1, 12, "src/c.py", 100, 111),
        ("src/c.py", 100, 111, "src/d.py", 1, 12),
        ("src/d.py", 1, 12, "src/a.py", 100, 111),
        ("src/a.py", 100, 111, "src/b.py", 100, 111),
        ("src/a.py", 50, 61, "src/b.py", 50, 61),
    ])
    anchors = {(f.file, f.line) for f in findings}
    assert ("src/a.py", 50) in anchors, findings
    assert len(findings) == 2, findings

    # A fragment cluster inside spans the parent actually
    # occupies is still the same duplication and drops.
    logic = block("delta", 25)
    for name in ("x", "y", "z"):
        _write(tmp_path, f"src/{name}.py", logic)
    findings = _jscpd_ends(tmp_path, [
        ("src/x.py", 1, 25, "src/y.py", 1, 25),
        ("src/x.py", 1, 25, "src/z.py", 1, 25),
        ("src/y.py", 5, 16, "src/z.py", 5, 16),
    ])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"


# ------------------------------------------------- phase 2d residuals

# Check that semgrep non literal regexp safe dropped raw kept.
def test_semgrep_non_literal_regexp_safe_dropped_raw_kept(tmp_path):
    regexp = ("javascript.lang.security.audit.detect-non-literal-regexp."
              "detect-non-literal-regexp")
    lines = [
        r"var reSpecialChars = /[.*+?^${}()|[\]\\]/g;",
        # Escaped fixed internal string, chained fixed replace.
        (r"var native = RegExp('^' + toString.call(hasOwnProperty)"
         r".replace(reRegExpChar, '\\$&')"
         r".replace(/hasOwnProperty|(function).*?(?=\\()/g, '$1.*?')"
         r" + '$');"),
        # Developer delimiter regexps recompiled from .source.
        "function template(options) {",
        "  var interpolate = options.interpolate || reNoMatch;",
        "  var delimiters = RegExp(",
        "    (options.escape || reNoMatch).source + '|' +",
        "    interpolate.source + '|' +",
        ("    (interpolate === reInterpolate ? reEsTemplate"
         " : reNoMatch).source + '|' +"),
        "    (options.evaluate || reNoMatch).source + '|$', 'g');",
        "  return delimiters;",
        "}",
        # Caller RegExp recompiled only to add the g flag.
        "function truncate(separator) {",
        "  if (isRegExp(separator) && !separator.global) {",
        ("    separator = RegExp(separator.source,"
         " flagsOf(separator) + 'g');"),
        "  }",
        "  return separator;",
        "}",
        # Fixed internal string via an in-file literal definition.
        "const PATTERN = '^fixed$';",
        "var fixed = new RegExp(PATTERN + '$');",
        # Escaped external input.
        (r"var escaped = new RegExp(userInput"
         r".replace(reSpecialChars, '\\$&'));"),
        # Raw external strings keep full severity, every shape:
        "var raw1 = new RegExp(userInput);",
        "var raw2 = new RegExp('^' + userInput + '$');",
        "var raw3 = new RegExp(config.source);",
        (r"var raw4 = new RegExp(userInput"
         r".replace(reSpecialChars, '$&'));"),
        "var raw5 = new RegExp(escapeRegExp(userInput) + other);",
        "let mutable = '^fixed$';",
        "mutable = userInput;",
        "var raw6 = new RegExp(mutable);",
    ]
    _write(tmp_path, "src/app.js", "\n".join(lines) + "\n")

    # Called by test_semgrep_non_literal_regexp_safe_dropped_raw_kept. Inputs: marker. Returns next
    # result.
    def line_of(marker):
        return next(i + 1 for i, text in enumerate(lines)
                    if marker in text)

    safe = [line_of(marker) for marker in
            ("var native", "var delimiters", "separator = RegExp",
             "var fixed", "var escaped")]
    assert _semgrep_many(
        tmp_path, [("src/app.js", regexp, "WARNING", line)
                   for line in safe]) == []
    raw = [line_of(f"var raw{i}") for i in range(1, 7)]
    kept = _semgrep_many(
        tmp_path, [("src/app.js", regexp, "WARNING", line)
                   for line in raw])
    assert [finding.line for finding in kept] == raw
    assert all(finding.severity == "Medium" for finding in kept)


# Called by test_jscpd_symmetric_tiling_gaps_merge_asymmetric_kept,
# test_jscpd_cluster_tiling_across_pairs_merges_neighbours_kept. Inputs: root, names, repeats.
# Returns None.
def _repeated_block_files(root, names, repeats=10):
    block = "".join(f"value = step_{i}(value)\n" for i in range(12))
    for name in names:
        _write(root, name, block * repeats)


# Check that jscpd symmetric tiling gaps merge asymmetric kept.
def test_jscpd_symmetric_tiling_gaps_merge_asymmetric_kept(tmp_path):
    _repeated_block_files(tmp_path, ["src/a.py", "src/b.py"])
    # Symmetric signature-sized gaps on both sides (12 and 14):
    # fragments tiling one larger duplicated region, one finding.
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/a.py", 25, 36, "src/b.py", 27, 38),
    ])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
    # Strongly asymmetric gaps (1 vs 14): distinct neighbouring
    # clones, both kept.
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/a.py", 14, 25, "src/b.py", 27, 38),
    ])
    assert len(findings) == 2, findings
    # Symmetric but far apart: distinct clones, both kept.
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 1, 12, "src/b.py", 1, 12),
        ("src/a.py", 49, 60, "src/b.py", 49, 60),
    ])
    assert len(findings) == 2, findings


# Check that jscpd cluster tiling across pairs merges neighbours kept.
def test_jscpd_cluster_tiling_across_pairs_merges_neighbours_kept(
        tmp_path):
    _repeated_block_files(
        tmp_path, ["src/a.py", "src/b.py", "src/c.py"])
    parent = [("src/a.py", 1, 12, "src/b.py", 1, 12),
              ("src/b.py", 1, 12, "src/c.py", 1, 12)]
    # Continuation fragment of a different pair (a-c), tiling
    # after the parent spans in both files at the same gap:
    # one duplicated region, one finding.
    findings = _jscpd_ends(
        tmp_path, parent + [("src/a.py", 25, 36, "src/c.py", 25, 36)])
    assert len(findings) == 1, findings
    assert findings[0].severity == "Medium"
    # Near in only one common file (counterpart far away): a
    # distinct clone in the gap, kept.
    findings = _jscpd_ends(
        tmp_path, parent + [("src/a.py", 25, 36, "src/c.py", 61, 72)])
    assert len(findings) == 2, findings
    # Near in both files but in inconsistent directions:
    # distinct clones, both kept.
    findings = _jscpd_ends(tmp_path, [
        ("src/a.py", 37, 48, "src/b.py", 37, 48),
        ("src/b.py", 37, 48, "src/c.py", 37, 48),
        ("src/a.py", 61, 72, "src/c.py", 13, 24),
    ])
    assert len(findings) == 2, findings
    # Sharing only one file with the parent cluster (the
    # Combinators shape): never merged away.
    findings = _jscpd_ends(
        tmp_path, parent + [("src/b.py", 25, 36, "src/c.py", 49, 60)])
    assert len(findings) == 2, findings


# Check that jscpd contained clone both sides deduped third copy kept.
def test_jscpd_contained_clone_both_sides_deduped_third_copy_kept(
        tmp_path):
    _repeated_block_files(
        tmp_path,
        ["src/a.py", "src/b.py", "src/c.py", "src/d.py"], repeats=8)
    # Parent cluster spans a[1,48] (implied by the long
    # counterpart), b[1,48], c[1,32] (merged fragments).
    parent = [("src/a.py", 1, 12, "src/b.py", 1, 48),
              ("src/b.py", 1, 12, "src/c.py", 1, 12),
              ("src/b.py", 21, 32, "src/c.py", 21, 32)]
    # Fragment clone contained on BOTH sides in the parent's
    # actual spans (a13-42 inside a[1,48], c13-18 inside
    # c[1,32]) dedups; its third copy in d.py is distinct
    # duplication and still reports.
    findings = _jscpd_ends(tmp_path, parent + [
        ("src/a.py", 13, 42, "src/c.py", 13, 18),
        ("src/a.py", 13, 42, "src/d.py", 13, 42),
    ])
    assert len(findings) == 2, findings
    third = next(f for f in findings if f.line == 13)
    assert "src/d.py (line 13)" in third.message
    assert "src/c.py" not in third.message
    # The same fragment with its counterpart OUTSIDE the
    # parent spans (c61-72) is its own duplication, kept.
    findings = _jscpd_ends(tmp_path, parent + [
        ("src/a.py", 13, 24, "src/c.py", 61, 72),
    ])
    assert len(findings) == 2, findings
    assert any(f.line == 13 for f in findings)


# ------------------------------------------- round 3 phase 2e residuals

# Check that biome template compile arg dropped ordinary string kept.
def test_biome_template_compile_arg_dropped_ordinary_string_kept(tmp_path):
    # The placeholder is the template compiler's input, on
    # purpose, even though `value` is a defined variable.
    _write(tmp_path, "lib/tpl.js",
           "const value = 2;\n"
           "const a = _.template('1${value}3')({ value });\n"
           "const b = Handlebars.compile('hi ${value}');\n"
           "const c = template('hi ${value}');\n"
           "const d = compile('hi ${value}');\n"
           "const e = renderTemplate('hi ${value}');\n"
           "const f = _.template(\n"
           "  'hi ${value}');\n")
    assert _biome(tmp_path, [
        ("lib/tpl.js", "lint/suspicious/noTemplateCurlyInString",
         "error", line) for line in (2, 3, 4, 5, 6, 8)]) == []
    # An ordinary call, a placeholder string in a neighbouring
    # statement, and a view-render call are forgotten backticks:
    # kept at Medium because the variable is defined.
    _write(tmp_path, "lib/app.js",
           "const name = readName();\n"
           "const a = format('hello ${name}');\n"
           "const b = _.template(other);"
           " const c = 'hello ${name}';\n"
           "const d = response.render('hello ${name}');\n")
    findings = _biome(tmp_path, [
        ("lib/app.js", "lint/suspicious/noTemplateCurlyInString",
         "error", line) for line in (2, 3, 4)])
    assert len(findings) == 3, findings
    assert all(f.severity == "Medium" for f in findings)


# Expected classification for biome unused read before reassign: excluded.
def test_biome_unused_read_before_reassign_dropped(tmp_path):
    # Continuation declarators read before a later
    # redeclaration overwrites them (the lodash shape).
    _write(tmp_path, "lib/check.js",
           "function check(assert) {\n"
           "  var first = { a: 1 },\n"
           "      second = { b: 2 },\n"
           "      total = merge(first, second);\n"
           "  assert.deepEqual(second.a, [{ b: 2 }]);\n"
           "  assert.deepEqual(total.a, [{ a: 1, b: 2 }]);\n"
           "  var first = { a: 3 },\n"
           "      second = { b: 4 },\n"
           "      total = merge(first, second);\n"
           "  use(second, total);\n"
           "}\n")
    assert _biome(tmp_path, [
        ("lib/check.js", "lint/correctness/noUnusedVariables",
         "error", line) for line in (3, 4)]) == []
    # A plain read with no reassignment, a compound-assignment
    # read, and a catch binding read in its block are used too.
    _write(tmp_path, "lib/used.js",
           "const expected = compute();\n"
           "assert.deepEqual(actual, expected);\n"
           "var count = 1;\n"
           "count += step;\n"
           "try { run(); } catch (error) { report(error); }\n")
    assert _biome(tmp_path, [
        ("lib/used.js", "lint/correctness/noUnusedVariables",
         "error", line) for line in (1, 3, 5)]) == []


# Check that biome unused truly unused and lookalikes kept.
def test_biome_unused_truly_unused_and_lookalikes_kept(tmp_path):
    cases = {
        # Never read at all.
        "lib/never.js": (
            "function check() {\n"
            "  var unused = compute();\n"
            "  use(other);\n"
            "}\n", 2),
        # Read only after a plain reassignment: the first
        # value is dead, the finding is true.
        "lib/dead.js": (
            "function check() {\n"
            "  var value = compute();\n"
            "  value = recompute();\n"
            "  use(value);\n"
            "}\n", 2),
        # A same-name read in a sibling function is a
        # different binding.
        "lib/sibling.js": (
            "function first() {\n"
            "  var hidden = compute();\n"
            "}\n"
            "function second() {\n"
            "  return hidden;\n"
            "}\n", 2),
        # String, property, and object-key mentions are not
        # reads of the variable.
        "lib/mentions.js": (
            "function check() {\n"
            "  var label = compute();\n"
            "  use('label', config.label, { label: 2 });\n"
            "}\n", 2),
        # A nested parameter shadows the name; its reads are
        # not reads of the outer declaration.
        "lib/shadow.js": (
            "function check(items) {\n"
            "  var item = compute();\n"
            "  return items.map(item => item.id);\n"
            "}\n", 2),
        "lib/shadow_fn.js": (
            "function check(items) {\n"
            "  var item = compute();\n"
            "  return items.map(function(item) {\n"
            "    return item.id;\n"
            "  });\n"
            "}\n", 2),
    }
    for rel, (text, line) in cases.items():
        _write(tmp_path, rel, text)
        findings = _biome(tmp_path, [(
            rel, "lint/correctness/noUnusedVariables",
            "error", line)])
        assert len(findings) == 1, (rel, findings)
        assert findings[0].severity == "Medium", (rel, findings)
    # An unused catch binding stays reported (Low) even when
    # an outer same-name variable is read after the block and
    # a later catch binds the same name.
    _write(tmp_path, "lib/catch.js",
           "function check(error) {\n"
           "  try { run(); } catch (error) { fallback(); }\n"
           "  try { again(); } catch (error) { fallback(); }\n"
           "  report(error);\n"
           "}\n")
    findings = _biome(tmp_path, [(
        "lib/catch.js", "lint/correctness/noUnusedVariables",
        "error", 2)])
    assert len(findings) == 1 and findings[0].severity == "Low"
