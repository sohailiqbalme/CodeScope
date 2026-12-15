# Pytest regression coverage for future, input. Fixtures supply the inputs. Tests return no value
# and report mismatches through assertions.
"""Future-error: a deprecated package is flagged High only when used.

Registry lookups are stubbed to None (offline) so these tests never
touch the network; the deprecated-package decision comes from the
built-in known-deprecated list alone.
"""
from pathlib import Path

import pytest

from codescope import future, input as input_mod


# Called by pytest fixture injection. Inputs: monkeypatch. Returns None. Changes test state.
@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(future, "pypi_info", lambda pkg: None)
    monkeypatch.setattr(future, "npm_info", lambda pkg: None)
    monkeypatch.setattr(future, "crates_info", lambda pkg: None)
    monkeypatch.setattr(future, "rubygems_info", lambda pkg: None)
    monkeypatch.setattr(future, "packagist_info", lambda pkg: None)


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_deprecated_used_is_high, test_pycrypto_used_is_high_via_alias. Inputs: tmp_path,
# manifest, code. Returns check_dependencies result. Writes files.
def _project(tmp_path: Path, manifest: str, code: dict):
    (tmp_path / "requirements.txt").write_text(manifest, encoding="utf-8")
    for name, text in code.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    return future.check_dependencies(tmp_path, files)


# Run the case in a disposable directory to isolate filesystem state.
def test_deprecated_used_is_high(tmp_path):
    """nose listed AND imported -> one High F1 finding."""
    findings = _project(
        tmp_path, "nose==1.3.7\n",
        {"app.py": "import nose\n\nprint(nose.run)\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "High"
    assert "actually used" in f1[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_deprecated_listed_but_unused_is_only_low(tmp_path):
    """nose listed but never imported -> Low only, never High."""
    findings = _project(
        tmp_path, "nose==1.3.7\n",
        {"app.py": "def add(a, b):\n    return a + b\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "Low"
    assert "never imported" in f1[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_pycrypto_used_is_high_via_alias(tmp_path):
    """pycrypto listed, imported as Crypto, and used -> High F1."""
    findings = _project(
        tmp_path, "pycrypto==2.6.1\n",
        {"app.py": "from Crypto.Cipher import AES\n\nprint(AES)\n"},
    )
    f1 = [f for f in findings if f.rule_id == "F1" and "pycrypto" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "High"


# Run the case in a disposable directory to isolate filesystem state.
def test_clean_dependency_has_no_finding(tmp_path):
    """A current, non-deprecated package with no registry data -> no F1."""
    findings = _project(
        tmp_path, "pytest==9.0.0\n",
        {"app.py": "import pytest\n"},
    )
    assert [f for f in findings if "pytest" in f.message] == []


# Run the case in a disposable directory to isolate filesystem state.
def test_manifest_in_subdirectory_is_found(tmp_path):
    """F1: a manifest one folder down (a ZIP scan extracts to
    <work>/<project>/, so requirements.txt is
    'sample-deps/requirements.txt') must still be found — the old
    root-only lookup silently reported no dependencies at all in a
    zipped project. The finding points at the manifest's real path."""
    (tmp_path / "sub").mkdir(exist_ok=True)
    (tmp_path / "sub" / "requirements.txt").write_text("nose==1.3.7\n", encoding="utf-8")
    (tmp_path / "sub" / "app.py").write_text("import nose\n\nprint(nose.run)\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1, f"expected one nose F1, got {findings}"
    assert f1[0].severity == "High"
    assert f1[0].file == "sub/requirements.txt", f"F1 points at {f1[0].file}"


# --- Regression tests: manifest parsers (2026-12-01, 12-language test) ---


# Run the case in a disposable directory to isolate filesystem state.
def test_parse_pyproject_dependencies(tmp_path):
    """pyproject.toml [project] dependencies parse with versions;
    an environment marker's version is not read as the pin."""
    (tmp_path / "pyproject.toml").write_text(
        "[project]\n"
        "name = \"demo\"\n"
        "dependencies = [\n"
        '    "markupsafe>=2.0",\n'
        '    "requests==2.31.0",\n'
        '    "importlib-metadata>=4.0; python_version < \\"3.10\\"",\n'
        '    "unpinned",\n'
        "]\n"
        "[project.optional-dependencies]\n"
        'test = ["pytest>=7.0"]\n',
        encoding="utf-8",
    )
    deps = {d.name: d.version for d in future.parse_manifests(tmp_path)}
    assert deps["markupsafe"] == "2.0"
    assert deps["requests"] == "2.31.0"
    assert deps["importlib-metadata"] == "4.0"
    assert deps["unpinned"] is None
    assert deps["pytest"] == "7.0"


# Run the case in a disposable directory to isolate filesystem state.
def test_parse_cargo_dependencies(tmp_path):
    """Cargo.toml dependency tables parse (string and table form,
    dev-dependencies, target-specific tables); [package] is not a dep."""
    (tmp_path / "Cargo.toml").write_text(
        "[package]\n"
        'name = "ripgrep"\n'
        'version = "16.0.0"\n'
        "\n"
        "[dependencies]\n"
        'serde = "1.0"\n'
        'regex = { version = "1.10", default-features = false }\n'
        "\n"
        "[dev-dependencies]\n"
        'criterion = "0.5"\n'
        "\n"
        "[target.'cfg(unix)'.dependencies]\n"
        'libc = "0.2"\n',
        encoding="utf-8",
    )
    deps = {d.name: d.version for d in future.parse_manifests(tmp_path)}
    assert deps == {"serde": "1.0", "regex": "1.10",
                    "criterion": "0.5", "libc": "0.2"}


# Run the case in a disposable directory to isolate filesystem state.
def test_parse_gemfile(tmp_path):
    """Gemfile `gem 'name', '~> 1.2'` lines parse; comments ignored."""
    (tmp_path / "Gemfile").write_text(
        "source 'https://rubygems.org'\n"
        "# comment\n"
        "gem 'sinatra', '~> 4.0'\n"
        "gem 'rack', '>= 2.0'\n"
        "gem 'rake'\n",
        encoding="utf-8",
    )
    deps = {d.name: d.version for d in future.parse_manifests(tmp_path)}
    assert deps == {"sinatra": "4.0", "rack": "2.0", "rake": None}


# Run the case in a disposable directory to isolate filesystem state.
def test_parse_composer(tmp_path):
    """composer.json require + require-dev parse; platform packages
    (php, ext-*, lib-*) are not dependencies."""
    (tmp_path / "composer.json").write_text(
        '{"require": {"php": "^8.1", "psr/http-message": "^2.0",'
        ' "ext-json": "*", "slim/psr7": "^1.6"},'
        ' "require-dev": {"phpunit/phpunit": "^10.0"}}',
        encoding="utf-8",
    )
    deps = {d.name: d.version for d in future.parse_manifests(tmp_path)}
    assert deps == {"psr/http-message": "2.0", "slim/psr7": "1.6",
                    "phpunit/phpunit": "10.0"}


# Run the case in a disposable directory to isolate filesystem state.
def test_pyproject_deprecated_used_is_high(tmp_path):
    """F1: a deprecated package declared in pyproject.toml (not
    requirements.txt) and imported in code is still High — jinja
    declares its dependencies only in pyproject.toml, so the old
    parser saw no dependencies at all for it."""
    (tmp_path / "pyproject.toml").write_text(
        "[project]\n"
        'dependencies = ["nose==1.3.7"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("import nose\n\nprint(nose.run)\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "nose" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "High"


# Run the case in a disposable directory to isolate filesystem state.
def test_cargo_clean_dependency_has_no_finding(tmp_path):
    """F1: a normal Cargo.toml dependency with no registry data
    produces no finding — the check fails open, it must not invent
    outdated warnings for a registry it cannot query."""
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies]\nserde = \"1.0\"\n", encoding="utf-8")
    (tmp_path / "main.rs").write_text("use serde::Serialize;\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    assert [f for f in findings if "serde" in f.message] == []


# --- Regression tests: registry clients (2026-12-01, fix round 3) ---
# The clients themselves are stubbed here (no network in tests); the
# live APIs were verified by hand against crates.io / RubyGems /
# Packagist (see the multi-language test report).


# Called by test_crates_outdated_fires, test_rubygems_outdated_fires. Inputs: monkeypatch, clients.
# Returns None. Changes test state.
def _registry(monkeypatch, **clients):
    """Stub registry clients with canned latest-version answers
    (or None to simulate a failed lookup)."""
    for name, answer in clients.items():
        if answer is None:
            monkeypatch.setattr(future, name, lambda pkg: None)
        else:
            monkeypatch.setattr(future, name, lambda pkg, a=answer: dict(a))


# Run the case in a disposable directory to isolate filesystem state.
def test_crates_outdated_fires(tmp_path, monkeypatch):
    """F1: a Cargo dependency pinned behind the crates.io latest
    version fires (ripgrep's 52 Cargo deps used to give 0 F1)."""
    _registry(monkeypatch, crates_info={
        "latest": "1.0.229", "yanked": False,
        "last_release": "2026-07-18T23:05:13Z"})
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies]\nserde = \"=1.0.0\"\n", encoding="utf-8")
    (tmp_path / "main.rs").write_text("use serde::Serialize;\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "serde" in f.message]
    assert len(f1) == 1
    assert "1.0.229" in f1[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_crates_current_has_no_finding(tmp_path, monkeypatch):
    """F1: a Cargo dependency already at the latest version is clean."""
    _registry(monkeypatch, crates_info={
        "latest": "1.0.229", "yanked": False,
        "last_release": "2026-07-18T23:05:13Z"})
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies]\nserde = \"1.0.229\"\n", encoding="utf-8")
    (tmp_path / "main.rs").write_text("use serde::Serialize;\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    assert [f for f in findings if "serde" in f.message] == []


# Run the case in a disposable directory to isolate filesystem state.
def test_rubygems_outdated_fires(tmp_path, monkeypatch):
    """F1: a Gemfile gem pinned behind the RubyGems latest fires."""
    _registry(monkeypatch, rubygems_info={
        "latest": "3.2.9", "yanked": False,
        "last_release": "2026-11-20T23:14:58Z"})
    (tmp_path / "Gemfile").write_text(
        "gem 'rack', '~> 2.0'\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text("require 'rack'\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "rack" in f.message]
    assert len(f1) == 1
    assert "3.2.9" in f1[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_packagist_outdated_and_abandoned(tmp_path, monkeypatch):
    """F1: a composer dependency pinned behind the Packagist latest
    fires; an abandoned package fires the deprecated check instead."""
    _registry(monkeypatch, packagist_info={
        "latest": "4.16.0", "yanked": False,
        "last_release": "2026-11-29T20:38:12+00:00"})
    (tmp_path / "composer.json").write_text(
        '{"require": {"slim/slim": "4.0.0"}}', encoding="utf-8")
    (tmp_path / "index.php").write_text(
        "<?php\nuse Slim\\App;\n", encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "slim/slim" in f.message]
    assert len(f1) == 1
    assert "4.16.0" in f1[0].message

    _registry(monkeypatch, packagist_info={
        "latest": "1.0.0", "yanked": False, "last_release": None,
        "deprecated": "Package abandoned; use new/pkg instead."})
    (tmp_path / "composer.json").write_text(
        '{"require": {"old/pkg": "^1.0"}}', encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    f1 = [f for f in findings if f.rule_id == "F1" and "old/pkg" in f.message]
    assert len(f1) == 1
    assert f1[0].severity == "Low"  # listed but never imported in code
    assert "abandoned" in f1[0].message.lower()


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_failure_fails_open(tmp_path, monkeypatch):
    """F1: a registry lookup that returns None (network down, 404,
    unknown package) produces no finding — never an invented one."""
    _registry(monkeypatch, crates_info=None, rubygems_info=None,
              packagist_info=None)
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies]\nserde = \"1.0\"\n", encoding="utf-8")
    (tmp_path / "Gemfile").write_text("gem 'rack', '~> 2.0'\n", encoding="utf-8")
    (tmp_path / "composer.json").write_text(
        '{"require": {"slim/slim": "^4.0"}}', encoding="utf-8")
    files = input_mod.discover_files(tmp_path)
    findings = future.check_dependencies(tmp_path, files)
    assert [f for f in findings if f.rule_id == "F1"] == []


# Run the case in a disposable directory to isolate filesystem state.
def test_version_tuple_strips_leading_v(tmp_path):
    """Packagist versions can carry a leading 'v' ('v4.16.0');
    the 'v' is not part of the number."""
    assert future._version_tuple("v4.16.0") == (4, 16, 0)
    assert future._version_tuple("4.16.0") == (4, 16, 0)
    assert future._major_behind("4.0", "4.16.0") is False
    assert future._major_behind("3.0", "4.16.0") is True
