# Pytest regression coverage for future, input. Fixtures supply the inputs. Tests return no value
# and report mismatches through assertions.
"""F1 regression tests: audit round 3, phase 2, stream C.

Root causes pinned here (all synthetic, both directions):
  * a dependency's line was the first textual occurrence of its
    name (project ``"name"``, a ``keywords`` entry, a script
    value) instead of its declaration inside the dependency
    section — in package.json and every manifest sharing the
    substring mechanism (composer.json, Cargo.toml,
    pyproject.toml, pom.xml);
  * a deprecated package mentioned only in a comment/string was
    claimed "actually used" (Medium for a devDependency) instead
    of unused (Low in every scope);
  * a deprecated package used only as a CLI in package.json
    scripts, via an HTML ``<script>``/``<link>``, or via a config
    reference was claimed "never imported / remove it";
  * the registry-incomplete warning did not name the dependency.
"""
import json
from pathlib import Path

import pytest

from codescope import future
from codescope import input as input_mod


# Called by pytest fixture injection. Inputs: monkeypatch. Returns None. Changes test state.
@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    for client in ("pypi_info", "npm_info", "crates_info",
                   "rubygems_info", "packagist_info"):
        monkeypatch.setattr(future, client, lambda pkg: None)


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by _used, test_scan_usage_agrees_with_is_used. Inputs: root, rel, text. Returns None.
# Writes files.
def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Called by test_cargo_inline_table_declaration_line,
# test_pom_line_is_artifact_inside_dependency_block. Inputs: root. Returns {d.name: d for d in
# future.parse_manifests(root)}.
def _deps_by_name(root: Path):
    return {d.name: d for d in future.parse_manifests(root)}


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_imported_dev_dependency_keeps_medium,
# test_incomplete_warning_names_the_dependency. Inputs: root, warnings. Returns check_dependencies
# result.
def _check(root: Path, warnings=None):
    files = input_mod.discover_files(root)
    return future.check_dependencies(root, files, warnings=warnings)


# Called by test_imported_dev_dependency_keeps_medium,
# test_mention_only_dev_dependency_is_unused_low. Inputs: findings, name. Returns list.
def _f1(findings, name):
    return [f for f in findings
            if f.rule_id == "F1" and name in f.message]


# --- 1. declaration line, not first textual occurrence -------------------

# Run the case in a disposable directory to isolate filesystem state.
def test_package_json_line_is_declaration_not_name_keyword_or_script(
        tmp_path):
    """Project name, a keywords entry and a script value all name
    the packages before their devDependency declarations."""
    _write(tmp_path, "package.json", "\n".join([
        "{",                                            # 1
        '  "name": "alpha-lib",',                       # 2
        '  "keywords": [',                              # 3
        '    "beta-lib",',                              # 4
        '    "gamma-lib"',                              # 5
        "  ],",                                         # 6
        '  "scripts": {',                               # 7
        '    "lint": "delta-lib"',                      # 8
        "  },",                                         # 9
        '  "dependencies": {',                          # 10
        '    "alpha-lib": "^1.0.0"',                    # 11
        "  },",                                         # 12
        '  "devDependencies": {',                       # 13
        '    "beta-lib": "^2.0.0",',                    # 14
        '    "gamma-lib": "^3.0.0",',                   # 15
        '    "delta-lib": "^4.0.0"',                    # 16
        "  }",                                          # 17
        "}",                                            # 18
    ]))
    deps = _deps_by_name(tmp_path)
    assert deps["alpha-lib"].line == 11   # not the "name" line 2
    assert deps["beta-lib"].line == 14    # not the keyword line 4
    assert deps["gamma-lib"].line == 15   # not the keyword line 5
    assert deps["delta-lib"].line == 16   # not the script line 8


# Run the case in a disposable directory to isolate filesystem state.
def test_package_json_same_package_runtime_and_dev_lines(tmp_path):
    """The same package declared in both sections (different
    specs) points at each section's own declaration."""
    _write(tmp_path, "package.json", "\n".join([
        "{",
        '  "dependencies": { "shared-lib": "^1.0.0" },',
        '  "devDependencies": {',
        '    "shared-lib": "^2.0.0",',
        '    "@scope/scoped-lib": "^1.0.0"',
        "  }",
        "}",
    ]))
    deps = future.parse_manifests(tmp_path)
    by_spec = {d.spec: d for d in deps if d.name == "shared-lib"}
    assert by_spec["^1.0.0"].line == 2
    assert by_spec["^1.0.0"].scope == "runtime"
    assert by_spec["^2.0.0"].line == 4
    assert by_spec["^2.0.0"].scope == "dev"
    assert _deps_by_name(tmp_path)["@scope/scoped-lib"].line == 5


# Check that composer line is declaration not name or keyword.
def test_composer_line_is_declaration_not_name_or_keyword(tmp_path):
    _write(tmp_path, "composer.json", "\n".join([
        "{",                                            # 1
        '  "name": "vendor/alpha-lib",',                # 2
        '  "keywords": ["vendor/beta-lib"],',           # 3
        '  "require": {',                               # 4
        '    "vendor/alpha-lib": "^1.0"',               # 5
        "  },",                                         # 6
        '  "require-dev": {',                           # 7
        '    "vendor/beta-lib": "^2.0"',                # 8
        "  }",                                          # 9
        "}",                                            # 10
    ]))
    deps = _deps_by_name(tmp_path)
    assert deps["vendor/alpha-lib"].line == 5
    assert deps["vendor/beta-lib"].line == 8
    assert deps["vendor/beta-lib"].scope == "dev"


# Run the case in a disposable directory to isolate filesystem state.
def test_cargo_line_is_declaration_in_its_own_table(tmp_path):
    """[package] name, a comment and a feature list mention the
    crates before their dependency tables; the same crate in
    runtime and dev tables points at both declarations."""
    _write(tmp_path, "Cargo.toml", "\n".join([
        "[package]",                                    # 1
        'name = "alpha-crate"',                         # 2
        "# beta-crate is mentioned in this comment",    # 3
        "[features]",                                   # 4
        'default = ["beta-crate"]',                     # 5
        "[dependencies]",                               # 6
        'alpha-crate = "1.0"',                          # 7
        'shared-crate = "1.0"',                         # 8
        "[dev-dependencies]",                           # 9
        'beta-crate = "2.0"',                           # 10
        'shared-crate = "2.0"',                         # 11
        "[dependencies.gamma-crate]",                   # 12
        'version = "3.0"',                              # 13
        "[target.'cfg(unix)'.dependencies]",            # 14
        'delta-crate = "4.0"',                          # 15
    ]))
    deps = future.parse_manifests(tmp_path)
    by_key = {(d.name, d.scope): d for d in deps}
    assert by_key[("alpha-crate", "runtime")].line == 7
    assert by_key[("beta-crate", "dev")].line == 10
    assert by_key[("shared-crate", "runtime")].line == 8
    assert by_key[("shared-crate", "dev")].line == 11
    assert by_key[("gamma-crate", "runtime")].line == 12
    assert by_key[("delta-crate", "runtime")].line == 14 + 1


# Run the case in a disposable directory to isolate filesystem state.
def test_pyproject_line_is_array_element_in_its_own_group(tmp_path):
    """A comment, the description and an earlier optional group
    carry the same requirement text before the real declaration;
    a multi-line array element keeps its own line."""
    _write(tmp_path, "pyproject.toml", "\n".join([
        "[project]",                                    # 1
        'name = "demo"',                                # 2
        'description = "uses alpha-lib>=1 heavily"',    # 3
        "# alpha-lib>=1 was considered here",           # 4
        "dependencies = [",                             # 5
        '    "beta-lib>=2",',                           # 6
        '    "alpha-lib>=1",',                          # 7
        "]",                                            # 8
        "[project.optional-dependencies]",              # 9
        'docs = ["alpha-lib>=2"]',                      # 10
        'test = [',                                     # 11
        '    "gamma-lib>=3",',                          # 12
        "]",                                            # 13
    ]))
    deps = future.parse_manifests(tmp_path)
    alpha = sorted((d for d in deps if d.name == "alpha-lib"),
                   key=lambda d: d.line)
    assert [d.line for d in alpha] == [7, 10]
    assert alpha[0].scope == "runtime"
    assert alpha[1].scope == "docs"
    assert _deps_by_name(tmp_path)["beta-lib"].line == 6
    assert _deps_by_name(tmp_path)["gamma-lib"].line == 12


# Run the case in a disposable directory to isolate filesystem state.
def test_pom_line_is_artifact_inside_dependency_block(tmp_path):
    """The project's own artifactId, a property and a plugin name
    the artifact before the dependency block; an exclusion's
    artifactId inside the block is not the declaration."""
    _write(tmp_path, "pom.xml", "\n".join([
        "<project>",                                    # 1
        "  <artifactId>alpha-lib</artifactId>",         # 2
        "  <properties>",                               # 3
        "    <beta.version>1.0</beta.version>",         # 4
        "  </properties>",                              # 5
        "  <build><plugins><plugin>",                   # 6
        "    <artifactId>beta-lib</artifactId>",        # 7
        "  </plugin></plugins></build>",                # 8
        "  <dependencies>",                             # 9
        "    <dependency>",                             # 10
        "      <groupId>org.example</groupId>",         # 11
        "      <artifactId>alpha-lib</artifactId>",     # 12
        "      <version>1.0</version>",                 # 13
        "      <exclusions><exclusion>",                # 14
        "        <artifactId>gamma-lib</artifactId>",   # 15
        "      </exclusion></exclusions>",              # 16
        "    </dependency>",                            # 17
        "    <dependency>",                             # 18
        "      <groupId>org.example</groupId>",         # 19
        "      <artifactId>beta-lib</artifactId>",      # 20
        "      <version>2.0</version>",                 # 21
        "      <scope>test</scope>",                    # 22
        "    </dependency>",                            # 23
        "  </dependencies>",                            # 24
        "</project>",                                   # 25
    ]))
    deps = _deps_by_name(tmp_path)
    assert deps["org.example:alpha-lib"].line == 12
    assert deps["org.example:beta-lib"].line == 20
    assert deps["org.example:beta-lib"].scope == "test"


# --- 2. deprecated-but-unused is Low; deprecated-and-used is not ---------

# Called by test_deprecated_severity_by_scope_and_usage. Inputs: name, spec, manifest, scope.
# Returns Dependency result.
def _dep(name, spec, manifest="package.json", scope="runtime"):
    return future.Dependency(
        name, future._spec_floor_version(spec), manifest,
        scope=scope, spec=spec)


# Check that deprecated severity by scope and usage.
@pytest.mark.parametrize("scope,used,severity", [
    ("runtime", False, "Low"),
    ("dev", False, "Low"),
    ("test", False, "Low"),
    ("runtime", True, "High"),
    ("dev", True, "Medium"),
    ("test", True, "Low"),
])
def test_deprecated_severity_by_scope_and_usage(scope, used, severity):
    result = future._findings_for_dep(
        _dep("request", "^2.88.0", scope=scope), used, None)
    assert [f.severity for f in result] == [severity]
    if used:
        assert "actually used" in result[0].message
    else:
        assert "never imported or otherwise used" in result[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_mention_only_dev_dependency_is_unused_low(tmp_path):
    """A comment/string mentioning the word is not usage: the
    deprecated devDependency is Low, not Medium 'actually used'.
    The true-unused finding still fires."""
    _write(tmp_path, "package.json", json.dumps({
        "name": "demo",
        "keywords": ["request"],
        "devDependencies": {"request": "^2.88.0"},
    }, indent=2))
    _write(tmp_path, "app.js",
           "// request handling is done by hand here\n"
           "const label = 'request';\n"
           "console.log(label);\n")
    findings = _f1(_check(tmp_path), "request")
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    assert "never imported or otherwise used" in findings[0].message
    assert "actually used" not in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_imported_dev_dependency_keeps_medium(tmp_path):
    """The other direction: a real import of the same deprecated
    devDependency keeps the dev-capped Medium."""
    _write(tmp_path, "package.json", json.dumps({
        "devDependencies": {"request": "^2.88.0"},
    }, indent=2))
    _write(tmp_path, "app.js",
           "const request = require('request');\nrequest('x');\n")
    findings = _f1(_check(tmp_path), "request")
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert "actually used" in findings[0].message


# --- 3. usage via scripts / HTML / config --------------------------------

# Called by test_usage_evidence_counts, test_mention_only_is_not_usage. Inputs: tmp_path, pkg,
# files. Returns bool.
def _used(tmp_path, pkg, files: dict) -> bool:
    for rel, text in files.items():
        _write(tmp_path, rel, text)
    rels = [Path(rel) for rel in files]
    return future.is_used(pkg, rels, tmp_path)


# Check that usage evidence counts.
@pytest.mark.parametrize("pkg,files", [
    # CLI invoked from package.json scripts (direct, npx, path).
    ("cli-lib", {"package.json": json.dumps({
        "scripts": {"style": "cli-lib --check ."},
        "devDependencies": {"cli-lib": "^1.0.0"}})}),
    ("cli-lib", {"package.json": json.dumps({
        "scripts": {"style": "npx cli-lib ."},
        "devDependencies": {"cli-lib": "^1.0.0"}})}),
    ("cli-lib", {"package.json": json.dumps({
        "scripts": {"style": "node ./node_modules/cli-lib/bin/cli.js"},
        "devDependencies": {"cli-lib": "^1.0.0"}})}),
    ("@scope/cli-lib", {"package.json": json.dumps({
        "scripts": {"style": "cli-lib ."},
        "devDependencies": {"@scope/cli-lib": "^1.0.0"}})}),
    # Composer scripts likewise.
    ("vendor/cli-lib", {"composer.json": json.dumps({
        "scripts": {"check": "cli-lib --check"},
        "require-dev": {"vendor/cli-lib": "^1.0"}})}),
    # HTML script/link references to the package's files.
    ("browser-lib", {"test/index.html":
                     '<script src="../node_modules/browser-lib/'
                     'dist/browser-lib.js"></script>'}),
    ("browser-lib", {"test/index.html":
                     '<link rel="stylesheet" '
                     'href="../node_modules/browser-lib/browser-lib.css">'}),
    ("browser-lib", {"index.html":
                     '<script src="https://cdn.example.invalid/'
                     'browser-lib@2.0.0/dist/browser-lib.js"></script>'}),
    # Config references.
    ("preset-lib", {".eslintrc.json":
                    json.dumps({"extends": ["preset-lib"]})}),
    ("preset-lib", {"babel.config.js":
                    "module.exports = { presets: ['preset-lib'] };\n"}),
    ("plugin-lib", {"settings.py":
                    "INSTALLED_APPS = ['plugin-lib']\n"}),
    ("plugin-lib", {"conftest.py":
                    "pytest_plugins = ['plugin-lib']\n"}),
    ("tool-lib", {".github/workflows/ci.yml":
                  "steps:\n  - run: tool-lib --check\n"}),
    ("tool-lib", {"Makefile": "check:\n\ttool-lib --check\n"}),
    ("tool-lib", {"scripts/check.sh": "#!/bin/sh\ntool-lib --check\n"}),
    ("crate-lib", {"Cargo.toml":
                   "[package]\nname = \"demo\"\n"
                   "[features]\ndefault = [\"crate-lib\"]\n"
                   "[dependencies]\ncrate-lib = \"1.0\"\n"}),
    ("tool-lib", {"pyproject.toml":
                  "[project]\nname = \"demo\"\n"
                  "dependencies = [\"tool-lib>=1\"]\n"
                  "[tool.demo]\nplugins = [\"tool-lib\"]\n"}),
    ("phpunit-lib", {"phpunit.xml":
                     '<phpunit bootstrap="vendor/phpunit-lib/'
                     'phpunit-lib/autoload.php"></phpunit>'}),
    # Loader/plugin flag arguments and HTML import maps.
    ("alpha-lib", {"package.json": json.dumps({
        "scripts": {"test": "mocha --require alpha-lib"},
        "devDependencies": {"alpha-lib": "^1.0.0"}})}),
    ("alpha-lib", {"index.html":
                   '<script type="importmap">{"imports": '
                   '{"alpha-lib": "/vendor/alpha-lib.js"}}</script>'}),
    # Imports, including subpath and namespace forms.
    ("alpha-lib", {"app.js": "import fp from 'alpha-lib/fp';\n"}),
    ("alpha-lib", {"app.py": "import alpha_lib\n"}),
    ("crate-lib", {"main.rs": "use crate_lib::Thing;\n"}),
    ("vendor/alpha-lib", {"index.php":
                          "<?php\nuse Vendor\\AlphaLib\\Thing;\n"}),
])
def test_usage_evidence_counts(tmp_path, pkg, files):
    assert _used(tmp_path, pkg, files) is True


# Check that mention only is not usage.
@pytest.mark.parametrize("pkg,files", [
    # Mentions: comment, string, keyword, name, description.
    ("alpha-lib", {"app.js": "// alpha-lib was removed\n"
                             "const s = 'alpha-lib';\n"}),
    ("alpha-lib", {"app.py": "# import alpha_lib\ns = 'alpha-lib'\n"}),
    ("alpha-lib", {"package.json": json.dumps({
        "name": "alpha-lib",
        "description": "alpha-lib helpers",
        "keywords": ["alpha-lib"],
        "devDependencies": {"alpha-lib": "^1.0.0"}})}),
    # Script argument / script name, not an invocation.
    ("alpha-lib", {"package.json": json.dumps({
        "scripts": {"echo": "echo alpha-lib",
                    "alpha-lib": "echo hi",
                    "run-it": "npm run alpha-lib"},
        "devDependencies": {"alpha-lib": "^1.0.0"}})}),
    # HTML text and ordinary links.
    ("browser-lib", {"index.html":
                     "<p>browser-lib tests</p>"
                     '<a href="https://example.invalid/browser-lib">'
                     "docs</a>"}),
    # Data JSON naming the package is not config.
    ("alpha-lib", {"data.json": json.dumps({"alpha-lib": {"x": 1}})}),
    # CI step name / echoed word.
    ("tool-lib", {".github/workflows/ci.yml":
                  "steps:\n  - name: tool-lib step\n"
                  "    run: echo tool-lib\n"}),
    # Ordinary code string list is not a config reference.
    ("plugin-lib", {"app.py": "PLUGINS = ['plugin-lib']\n"}),
    # Declaration sections alone never count (every manifest).
    ("alpha-lib", {"requirements.txt": "alpha-lib==1.0\n"}),
    ("alpha-lib", {"pyproject.toml":
                   "[project]\nname = \"demo\"\n"
                   "dependencies = [\"alpha-lib>=1\"]\n"}),
    ("crate-lib", {"Cargo.toml":
                   "[package]\nname = \"crate-lib\"\n"
                   "[dependencies]\ncrate-lib = \"1.0\"\n"}),
    # A short flag on an unrelated command is not a loader.
    ("alpha-lib", {"package.json": json.dumps({
        "scripts": {"clean": "rm -r alpha-lib"},
        "devDependencies": {"alpha-lib": "^1.0.0"}})}),
    # A prefix package is not used by the longer package's import.
    ("alpha", {"app.py": "# alpha-beta is the new name\n"
                         "import alpha_beta\n"}),
])
def test_mention_only_is_not_usage(tmp_path, pkg, files):
    assert _used(tmp_path, pkg, files) is False


# Run the case in a disposable directory to isolate filesystem state.
def test_script_used_deprecated_dev_dependency_is_medium(tmp_path,
                                                           monkeypatch):
    """End to end: a deprecated devDependency used only as a CLI
    in scripts is 'actually used' at dev Medium — never the false
    'never imported / remove it' Low."""
    monkeypatch.setattr(
        future, "npm_info",
        lambda pkg: {"latest": "3.0.0", "yanked": False,
                     "last_release": None,
                     "deprecated": "Package deprecated."})
    _write(tmp_path, "package.json", json.dumps({
        "scripts": {"style": "cli-lib ."},
        "devDependencies": {"cli-lib": "^3.0.0"},
    }, indent=2))
    findings = _f1(_check(tmp_path), "cli-lib")
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert "actually used" in findings[0].message
    assert "never imported" not in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_html_used_deprecated_dev_dependency_is_medium(tmp_path,
                                                         monkeypatch):
    """End to end through check_dependencies: discovery does not
    list HTML, so the usage scan must augment it — a package
    loaded only via <script>/<link> in test HTML is used."""
    monkeypatch.setattr(
        future, "npm_info",
        lambda pkg: {"latest": "2.0.0", "yanked": False,
                     "last_release": None,
                     "deprecated": "Package deprecated."})
    _write(tmp_path, "package.json", json.dumps({
        "devDependencies": {"browser-lib": "^2.0.0"},
    }, indent=2))
    _write(tmp_path, "test/index.html",
           '<link rel="stylesheet" '
           'href="../node_modules/browser-lib/browser-lib.css">\n'
           '<script src="../node_modules/browser-lib/'
           'browser-lib.js"></script>\n')
    findings = _f1(_check(tmp_path), "browser-lib")
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
    assert "actually used" in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_scan_usage_agrees_with_is_used(tmp_path):
    """Single-pass scan and per-package check agree, including
    the prefix-name case: 'alpha' is not used by an alpha_beta
    import or an alpha-beta comment; 'alpha-beta' is."""
    _write(tmp_path, "requirements.txt",
           "alpha==1.0\nalpha-beta==2.0\nrequests==2.0\n")
    _write(tmp_path, "app.py",
           "# alpha-beta is the new name\nimport alpha_beta\n")
    _write(tmp_path, "other.py", "import requests\n")
    _write(tmp_path, "package.json", json.dumps({
        "scripts": {"lint": "alpha-beta --check"},
        "devDependencies": {"alpha-beta": "^2.0.0"}}))
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    deps = future.parse_manifests(tmp_path)
    used = future.scan_usage(tmp_path, files, deps)
    expected = [future.is_used(d.name, files, tmp_path) for d in deps]
    assert used == expected
    by_name = {d.name: u for d, u in zip(deps, used)}
    assert by_name["alpha"] is False
    assert by_name["alpha-beta"] is True
    assert by_name["requests"] is True


# --- 4. registry-incomplete warning names the dependency -----------------

# Run the case in a disposable directory to isolate filesystem state.
def test_incomplete_warning_names_the_dependency(tmp_path, monkeypatch):
    """One of two lookups fails: the warning names that package
    (and only that one), with the count."""
    # Called by local test harness. Inputs: pkg.
    def pypi(pkg):
        if pkg == "missing-lib":
            return None
        return {"latest": "2.0.0", "yanked": False,
                "last_release": None}

    monkeypatch.setattr(future, "pypi_info", pypi)
    _write(tmp_path, "requirements.txt",
           "present-lib==2.0.0\nmissing-lib==1.0.0\n")
    _write(tmp_path, "app.py", "import present_lib\n")
    warnings: list[str] = []
    _check(tmp_path, warnings=warnings)
    assert len(warnings) == 1
    assert "incomplete for 1 of 2" in warnings[0]
    assert "missing-lib" in warnings[0]
    assert "present-lib" not in warnings[0]


# Run the case in a disposable directory to isolate filesystem state.
def test_incomplete_warning_names_budget_skipped(tmp_path, monkeypatch):
    """Budget-skipped lookups are named too, via the parallel
    lookup's incomplete_names out-parameter."""
    import time

    # Called by local test harness. Inputs: pkg. Returns mapping.
    def slow(pkg):
        time.sleep(2)
        return {"latest": "2.0", "yanked": False, "last_release": None}

    monkeypatch.setattr(future, "pypi_info", slow)
    monkeypatch.setattr(future, "REGISTRY_STAGE_BUDGET_SECONDS", 0.2)
    _write(tmp_path, "requirements.txt", "slow-lib==1.0\n")
    deps = future.parse_manifests(tmp_path)
    names: list[str] = []
    _infos, incomplete, budget_skipped = \
        future.lookup_registries_parallel(deps, incomplete_names=names)
    assert budget_skipped == 1
    assert incomplete == 0
    assert names == ["slow-lib"]


# Run the case in a disposable directory to isolate filesystem state.
def test_incomplete_warning_truncates_long_list_with_count(
        tmp_path, monkeypatch):
    """A long offline list is truncated with its remainder
    counted, never dropped silently."""
    monkeypatch.setattr(future, "pypi_info", lambda pkg: None)
    _write(tmp_path, "requirements.txt", "".join(
        f"lib-{i:02d}==1.0\n" for i in range(25)))
    warnings: list[str] = []
    _check(tmp_path, warnings=warnings)
    assert len(warnings) == 1
    assert "incomplete for 25 of 25" in warnings[0]
    assert "lib-00" in warnings[0]
    assert "and 5 more" in warnings[0]


# Run the case in a disposable directory to isolate filesystem state.
def test_cargo_inline_table_declaration_line(tmp_path):
    """Inline-table form: the key inside the dependencies
    assignment itself, not an earlier mention."""
    _write(tmp_path, "Cargo.toml", "\n".join([
        "[package]",                                    # 1
        'name = "alpha-crate"',                         # 2
        'dependencies = { alpha-crate = "1.0", '
        'beta-crate = "2.0" }',                         # 3
    ]))
    deps = _deps_by_name(tmp_path)
    assert deps["alpha-crate"].line == 3
    assert deps["beta-crate"].line == 3
