# Pytest regression coverage for future. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""F1 regression tests: Medium/Low audit round 2, stream B.

Root causes pinned here (all synthetic, both directions):
  * a version RANGE was read as an exact pin at its floor — or at a
    digit inside the package name — so ranges that already allow
    the latest release fired false "pinned at X" findings;
  * dependency scope was ignored for outdatedness (test/docs
    section pins and devDependencies fired Medium, unlabelled,
    while the same pins were capped Low by the vulnerability path);
  * "no release in over 2 years" fired Medium even for packages
    already at their latest release, implying an upgrade exists.

Design under test: exact/locked major-behind runtime = Medium;
range-exclusion and staleness = Low with honest wording; any
non-runtime outdated/stale finding = Low and labelled; deprecated
and used keeps round-1 caps (High/Medium/Low by scope).
"""
import json
from datetime import date, timedelta
from pathlib import Path

import pytest

from codescope import future

FRESH = (date.today() - timedelta(days=30)).isoformat()
STALE = (date.today() - timedelta(days=365 * 3)).isoformat()


# Called by findings, test_sample_deps_planted_f1_still_fire. Inputs: latest, last_release, extra.
# Returns mapping.
def info(latest, last_release=FRESH, **extra):
    return {"latest": latest, "yanked": False,
            "last_release": last_release, **extra}


# Called by test_cargo_exact_operator_is_a_pin, test_floor_above_latest_is_not_behind. Inputs:
# name, spec, manifest, scope, kw. Returns Dependency result.
def dep(name, spec, manifest="requirements.txt", scope="runtime", **kw):
    return future.Dependency(
        name, future._spec_floor_version(spec), manifest,
        scope=scope, spec=spec, **kw)


# Called by test_example_manifest_label, test_requirements_section_scope. Inputs: d, latest, used,
# last_release, extra. Returns _findings_for_dep result.
def findings(d, latest, used=True, last_release=FRESH, **extra):
    return future._findings_for_dep(
        d, used, info(latest, last_release, **extra))


# --- range already allows the latest: NO finding ---------------------------

# Check that range allowing latest does not fire.
@pytest.mark.parametrize("spec,manifest,latest", [
    (">=3,<5", "pyproject.toml", "4.4.1"),      # floor is not a pin
    (">=3.1.2", "pyproject.toml", "3.1.6"),     # minimum bound
    ("==1.*", "pyproject.toml", "1.0.9"),       # wildcard prefix
    (">=0.18.0", "pyproject.toml", "0.26.0"),
    ("^4.4.0", "package.json", "4.4.3"),        # caret permits patch
    ("^4.0", "composer.json", "4.16.0"),
    ("1.0", "Cargo.toml", "1.0.229"),           # bare Cargo = caret
    ("~=1.4", "requirements.txt", "1.9.0"),     # compatible release
    ("~1.2", "composer.json", "1.9.0"),         # composer tilde
    ("1.2.x", "package.json", "1.2.9"),         # wildcard
    (">=1.0,!=1.5.0", "requirements.txt", "1.6.0"),
    ("^1.0.0 || ^2.0.0", "package.json", "2.3.0"),
    ("1.2.0 - 2.3.0", "package.json", "2.0.0"),  # hyphen range
    ("*", "package.json", "9.9.9"),
    (None, "pyproject.toml", "9.9.9"),          # unpinned
])
def test_range_allowing_latest_does_not_fire(spec, manifest, latest):
    assert findings(dep("somelib", spec, manifest), latest) == []


# Run the case in a disposable directory to isolate filesystem state.
def test_digit_in_package_name_is_not_a_version(tmp_path):
    """`lib2>=3,<5`: the pin was once read as "2" from the name."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["lib2>=3,<5"]\n', encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].name == "lib2"
    assert deps[0].version == "3"
    assert deps[0].exact is False
    assert deps[0].line == 2
    assert findings(deps[0], "4.4.1") == []


# --- range excludes the latest: Low, honest wording ------------------------

# Check that range excluding latest is low and not called a pin.
@pytest.mark.parametrize("spec,manifest,latest", [
    (">=10,<15", "pyproject.toml", "15.0.0"),   # upper-bound cap
    ("^2.0.1", "package.json", "3.1.0"),        # caret excludes major
    ("==1.*", "pyproject.toml", "2.0.0"),
    ("~> 2.0", "Gemfile", "3.2.9"),
    ("<2", "requirements.txt", "3.0.0"),
    ("^0.2.3", "package.json", "0.3.0"),        # caret on 0.x
])
def test_range_excluding_latest_is_low_and_not_called_a_pin(
        spec, manifest, latest):
    result = findings(dep("somelib", spec, manifest), latest)
    assert len(result) == 1
    assert result[0].severity == "Low"
    assert "pinned at" not in result[0].message
    assert f"declared as '{spec}'" in result[0].message
    assert "excludes the latest release" in result[0].message
    assert latest in result[0].message


# Check that floor above latest is not behind.
def test_floor_above_latest_is_not_behind():
    assert findings(dep("somelib", ">=99"), "2.0.0") == []


# --- exact pins: true detection preserved ----------------------------------

# Expected classification for exact major behind runtime is: Medium.
def test_exact_major_behind_runtime_is_medium():
    result = findings(dep("somelib", "==5.0.1"), "9.1.0")
    assert len(result) == 1
    assert result[0].severity == "Medium"
    assert "pinned at 5.0.1" in result[0].message
    assert "major version behind" in result[0].message
    assert "capped" not in result[0].message


# Expected classification for exact minor behind runtime is: Low.
def test_exact_minor_behind_runtime_is_low():
    result = findings(dep("somelib", "==1.16.2", "package.json"), "1.16.3")
    assert [f.severity for f in result] == ["Low"]
    assert "pinned at 1.16.2" in result[0].message


# Check that exact pin at latest with padding is clean.
def test_exact_pin_at_latest_with_padding_is_clean():
    assert findings(dep("somelib", "==1.0"), "1.0.0") == []
    assert findings(dep("somelib", "1.2.3", "package.json"), "1.2.3") == []


# Check that cargo exact operator is a pin.
def test_cargo_exact_operator_is_a_pin():
    result = findings(dep("somelib", "=1.0.0", "Cargo.toml"), "2.0.0")
    assert [f.severity for f in result] == ["Medium"]
    assert "pinned at 1.0.0" in result[0].message


# --- scope: outdatedness caps at Low outside runtime, labelled -------------

# Check that non runtime exact major behind is low labelled.
@pytest.mark.parametrize("scope", ["dev", "test", "docs", "example",
                                   "fixture"])
def test_non_runtime_exact_major_behind_is_low_labelled(scope):
    result = findings(
        dep("somelib", "==1.0.0", "package.json", scope=scope), "3.0.0")
    assert len(result) == 1
    assert result[0].severity == "Low"
    assert f"[{scope}-only dependency: severity capped at Low]" \
        in result[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_requirements_section_scope(tmp_path):
    """Section comments set scope, as the vulnerability path reads
    them: Documentation / Tests pins cap Low, runtime stays Medium."""
    (tmp_path / "requirements.txt").write_text(
        "# Runtime dependencies\n"
        "runtime-lib==1.0.0\n"
        "\n# Documentation\n"
        "docs-lib==1.0.0\n"
        "\n# Tests & Linting\n"
        "test-lib==1.0.0\n",
        encoding="utf-8")
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["runtime-lib"].scope == "runtime"
    assert deps["docs-lib"].scope == "docs"
    assert deps["test-lib"].scope == "test"
    runtime = findings(deps["runtime-lib"], "2.0.0")
    assert runtime[0].severity == "Medium"
    assert "capped" not in runtime[0].message
    docs = findings(deps["docs-lib"], "2.0.0")
    assert docs[0].severity == "Low"
    assert "[docs-only dependency: severity capped at Low]" \
        in docs[0].message
    assert docs[0].line == 5
    test = findings(deps["test-lib"], "2.0.0")
    assert test[0].severity == "Low"
    assert "[test-only dependency: severity capped at Low]" \
        in test[0].message


# Check that requirements filename scope.
def test_requirements_filename_scope(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text(
        "dev-lib==1.0.0\n", encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].scope == "dev"
    result = findings(deps[0], "2.0.0")
    assert result[0].severity == "Low"
    assert "dev-only dependency" in result[0].message


# Check that package JSON dev scope and line.
def test_package_json_dev_scope_and_line(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"runtime-lib": "1.0.0"},
        "devDependencies": {"dev-lib": "1.0.0"},
    }, indent=2), encoding="utf-8")
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["dev-lib"].scope == "dev"
    assert deps["dev-lib"].line > 0
    dev = findings(deps["dev-lib"], "8.0.0")
    assert dev[0].severity == "Low"
    assert "[dev-only dependency: severity capped at Low]" \
        in dev[0].message
    runtime = findings(deps["runtime-lib"], "8.0.0")
    assert runtime[0].severity == "Medium"


# Check that pyproject docs extra scope.
def test_pyproject_docs_extra_scope(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\n"
        'dependencies = ["runtime-lib>=1,<2"]\n'
        "[project.optional-dependencies]\n"
        'docs = ["docs-lib==1.0.0"]\n'
        'cli = ["cli-lib>=10,<15"]\n',
        encoding="utf-8")
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["docs-lib"].scope == "docs"
    assert deps["cli-lib"].scope == "runtime"  # optional runtime extra
    docs = findings(deps["docs-lib"], "2.0.0")
    assert docs[0].severity == "Low"
    assert "docs-only dependency" in docs[0].message
    cli = findings(deps["cli-lib"], "15.0.0")
    assert cli[0].severity == "Low"  # range exclusion, not scope
    assert "capped" not in cli[0].message
    assert "pinned at" not in cli[0].message


# Check that example manifest label.
def test_example_manifest_label(tmp_path):
    (tmp_path / "examples" / "demo").mkdir(parents=True)
    (tmp_path / "examples" / "demo" / "package.json").write_text(
        json.dumps({"dependencies": {"somelib": "1.0.0"}}),
        encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    result = findings(deps[0], "2.0.0")
    assert result[0].severity == "Low"
    assert "[example manifest: severity capped at Low]" \
        in result[0].message


# Check that same declaration runtime and dev is one runtime dep.
def test_same_declaration_runtime_and_dev_is_one_runtime_dep(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"somelib": "^1.0.0"},
        "devDependencies": {"somelib": "^1.0.0"},
    }), encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert len(deps) == 1
    assert deps[0].scope == "runtime"


def test_deprecated_dev_keeps_medium_cap_labelled():
    """Round-1 caps survive for deprecated: dev = Medium (not Low),
    and the label states the cap that bound the finding."""
    result = future._findings_for_dep(
        dep("request", "^2.88.0", "package.json", scope="dev"),
        True, None)
    assert result[0].severity == "Medium"
    assert "[dev-only dependency: severity capped at Medium]" \
        in result[0].message
    assert "declared as '^2.88.0'" in result[0].message
    assert "pinned" not in result[0].message


# --- staleness --------------------------------------------------------------

# Check that stale at latest exact is low and says no upgrade.
def test_stale_at_latest_exact_is_low_and_says_no_upgrade():
    result = findings(dep("somelib", "==1.9.0"), "1.9.0",
                      last_release=STALE)
    assert len(result) == 1
    assert result[0].severity == "Low"
    assert "latest release" in result[0].message
    assert "no newer version is available" in result[0].message


# Expected classification for stale range allowing latest is: Low.
def test_stale_range_allowing_latest_is_low():
    result = findings(dep("somelib", ">=1.9.0", "pyproject.toml"),
                      "1.9.0", last_release=STALE)
    assert len(result) == 1
    assert result[0].severity == "Low"
    assert "already allows its latest release" in result[0].message
    assert "pinned at" not in result[0].message


# Expected classification for stale exact minor behind is not: Medium.
def test_stale_exact_minor_behind_is_not_medium():
    result = findings(dep("somelib", "==1.0.0"), "1.1.0",
                      last_release=STALE)
    assert [f.severity for f in result] == ["Low"]
    assert "no release in over 2 years" in result[0].message


# Expected classification for stale exact major behind runtime stays: Medium.
def test_stale_exact_major_behind_runtime_stays_medium():
    result = findings(dep("somelib", "==1.0.0"), "2.0.0",
                      last_release=STALE)
    assert [f.severity for f in result] == ["Medium"]


# Check that stale unpinned is low fresh unpinned is clean.
def test_stale_unpinned_is_low_fresh_unpinned_is_clean():
    assert findings(dep("somelib", None, "pyproject.toml"), "1.0.0") == []
    result = findings(dep("somelib", None, "pyproject.toml"), "1.0.0",
                      last_release=STALE)
    assert [f.severity for f in result] == ["Low"]


# --- lockfile-resolved versions ---------------------------------------------

# Check that package lock resolved version is locked.
def test_package_lock_resolved_version_is_locked(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"somelib": "^1.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"name": "demo"},
                     "node_modules/somelib": {"version": "1.2.0"}},
    }), encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].resolved_version == "1.2.0"
    result = findings(deps[0], "2.0.0")
    assert result[0].severity == "Medium"
    assert "locked at 1.2.0" in result[0].message


# Check that uv lock resolved version is locked.
def test_uv_lock_resolved_version_is_locked(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["somelib>=1.0"]\n', encoding="utf-8")
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "somelib"\nversion = "1.0.0"\n',
        encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].resolved_version == "1.0.0"
    result = findings(deps[0], "1.5.0")
    assert result[0].severity == "Low"
    assert "locked at 1.0.0" in result[0].message


# Check that range without lockfile allowing latest stays clean.
def test_range_without_lockfile_allowing_latest_stays_clean(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"somelib": "^1.0.0"}}), encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].resolved_version is None
    assert findings(deps[0], "1.9.0") == []


# --- yanked / non-registry ---------------------------------------------------

# Check that yanked only condemns the exact yanked version.
def test_yanked_only_condemns_the_exact_yanked_version():
    yanked = {"yanked": True}
    exact = findings(dep("somelib", "==2.0.0"), "2.0.0", **yanked)
    assert [f.severity for f in exact] == ["High"]
    assert "yanked" in exact[0].message
    # A range resolves past the yanked release: no yanked finding.
    ranged = findings(dep("somelib", ">=1.0"), "2.0.0", **yanked)
    assert ranged == []
    # Pinned to an older, non-yanked version: outdated, not yanked.
    older = findings(dep("somelib", "==1.0.0"), "2.0.0", **yanked)
    assert older and "yanked" not in older[0].message


# Check that non registry npm spec has no finding.
@pytest.mark.parametrize("spec", [
    "file:../somelib", "workspace:*", "git+https://example.invalid/x.git",
    "npm:other-lib@1.0.0", "link:../somelib",
])
def test_non_registry_npm_spec_has_no_finding(spec):
    d = dep("moment", spec, "package.json")
    assert future._findings_for_dep(d, True, info("2.30.0")) == []
    assert future._registry_lookup_for(d) == (None, None)


# Check that python direct url has no finding.
def test_python_direct_url_has_no_finding(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "nose @ https://example.invalid/nose.tar.gz\n", encoding="utf-8")
    deps = future.parse_manifests(tmp_path)
    assert deps[0].non_registry is True
    assert future._findings_for_dep(deps[0], True, None) == []


# --- spec semantics table (both directions) ---------------------------------

# Check that spec allows table.
@pytest.mark.parametrize("spec,eco,version,allowed", [
    ("~=1.4.5", "python", "1.4.9", True),
    ("~=1.4.5", "python", "1.5.0", False),
    ("~=1.4", "python", "2.0", False),
    ("!=1.5.*", "python", "1.5.1", False),
    ("!=1.5.*", "python", "1.6.0", True),
    ("^0.0.3", "npm", "0.0.4", False),
    ("^0.0", "npm", "0.0.9", True),
    ("^0.0", "npm", "0.1.0", False),
    ("~1.2.3", "npm", "1.3.0", False),
    ("~1.2", "npm", "1.3.0", False),
    ("~1.2.3", "composer", "1.3.0", False),
    (">1.2", "npm", "1.2.9", False),   # npm partial comparator
    (">1.2", "npm", "1.3.0", True),
    ("<=1.2", "npm", "1.2.9", True),
    ("<=1.2", "npm", "1.3.0", False),
    ("~> 2.0.0", "ruby", "2.1.0", False),
    ("~> 2.0", "ruby", "2.9.0", True),
    ("1.2", "cargo", "1.9.0", True),   # cargo caret
    ("1.2", "cargo", "2.0.0", False),
    ("=1.2", "cargo", "1.2.9", True),  # partial equality = prefix
    ("[1.0,2.0)", "maven", "1.5", True),
    ("[1.0,2.0)", "maven", "2.0", False),
    ("(,1.0]", "maven", "1.0", True),
    ("dev-main", "composer", "1.0.0", None),  # branch: cannot tell
    ("beta", "npm", "1.0.0", None),           # dist-tag: cannot tell
])
def test_spec_allows_table(spec, eco, version, allowed):
    assert future._spec_allows(spec, eco, version) is allowed


# Check that spec is exact table.
@pytest.mark.parametrize("spec,eco,exact", [
    ("==1.2.3", "python", True),
    ("==1.*", "python", False),
    (">=1.2.3", "python", False),
    ("1.2.3", "npm", True),
    ("1.2", "npm", False),
    ("^1.2.3", "npm", False),
    ("1.2.3", "cargo", False),   # bare cargo version is a caret range
    ("=1.2.3", "cargo", True),
    ("1.2.3", "composer", True),
    ("1.2.3", "ruby", True),
    ("[1.2.3]", "maven", True),
    ("[1.0,2.0)", "maven", False),
    (None, "python", False),
])
def test_spec_is_exact_table(spec, eco, exact):
    assert future._spec_is_exact(spec, eco) is exact


# --- planted sample still fires ----------------------------------------------

def test_sample_deps_planted_f1_still_fire():
    """sample-deps plants 5 F1 deps (nose/pycrypto/moment deprecated,
    requests + lodash exact pins behind). With canned registry data
    all five must still fire, lodash major-behind at Medium."""
    root = Path(__file__).resolve().parent.parent / "samples" / "sample-deps"
    deps = {d.name: d for d in future.parse_manifests(root)}
    assert set(deps) == {"nose", "pycrypto", "requests", "lodash",
                         "moment"}
    canned = {
        "nose": None, "pycrypto": None,
        "requests": info("2.32.0"),
        "lodash": info("4.17.21"),
        "moment": info("2.30.1"),
    }
    fired = {}
    for name, d in deps.items():
        result = future._findings_for_dep(d, True, canned[name])
        assert len(result) == 1, f"{name}: {result}"
        fired[name] = result[0]
    assert fired["nose"].severity == "High"
    assert fired["pycrypto"].severity == "High"
    assert fired["moment"].severity == "High"
    assert "declared as '^2.29.4'" in fired["moment"].message
    assert fired["lodash"].severity == "Medium"
    assert "pinned at 3.10.0" in fired["lodash"].message
    assert fired["requests"].severity == "Low"
    assert "pinned at 2.18.0" in fired["requests"].message


# ------------------------------------------- stream D re-verification

# Run the case in a disposable directory to isolate filesystem state.
def test_requirements_unrecognised_header_resets_to_default(tmp_path):
    """'# Packaging' after '# Documentation' resets to the file
    default instead of inheriting docs scope; a long explanatory
    note under a header keeps the section scope."""
    (tmp_path / "requirements.txt").write_text(
        "# Documentation\n"
        "# These versions are pinned because the theme breaks "
        "otherwise.\n"
        "docs-lib==1.0.0\n"
        "\n# Packaging\n"
        "build-tool==1.0.0\n"
        "\n# Tests\n"
        "test-lib==1.0.0\n",
        encoding="utf-8")
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["docs-lib"].scope == "docs"
    assert deps["build-tool"].scope == "runtime"
    assert deps["test-lib"].scope == "test"
    build = findings(deps["build-tool"], "2.0.0")
    assert build[0].severity == "Medium"  # runtime major-behind
    assert "docs-only" not in build[0].message
    docs = findings(deps["docs-lib"], "2.0.0")
    assert docs[0].severity == "Low"
    assert "[docs-only dependency: severity capped at Low]" \
        in docs[0].message


# Check that requirements unrecognised header resets to filename scope.
def test_requirements_unrecognised_header_resets_to_filename_scope(
        tmp_path):
    (tmp_path / "requirements-dev.txt").write_text(
        "# Documentation\ndocs-lib==1.0.0\n"
        "\n# Packaging\nbuild-tool==1.0.0\n",
        encoding="utf-8")
    deps = {d.name: d for d in future.parse_manifests(tmp_path)}
    assert deps["docs-lib"].scope == "docs"
    assert deps["build-tool"].scope == "dev"  # filename default


def test_f1_label_ceiling_when_base_already_low():
    """Base severity already Low: the scope label must say
    'severity ceiling Low', not claim a cap that never applied.
    A base above the cap still says 'capped at Low'."""
    ranged = findings(
        dep("somelib", "^1.0.0", "package.json", scope="dev"), "2.0.0")
    assert ranged[0].severity == "Low"
    assert "[dev-only dependency: severity ceiling Low]" \
        in ranged[0].message
    assert "capped at" not in ranged[0].message
    minor = findings(
        dep("somelib", "==1.0.0", "package.json", scope="dev"), "1.1.0")
    assert "[dev-only dependency: severity ceiling Low]" \
        in minor[0].message
    stale = findings(
        dep("somelib", "==1.0.0", "package.json", scope="docs"),
        "1.0.0", last_release=STALE)
    assert "[docs-only dependency: severity ceiling Low]" \
        in stale[0].message
    major = findings(
        dep("somelib", "==1.0.0", "package.json", scope="dev"), "2.0.0")
    assert "[dev-only dependency: severity capped at Low]" \
        in major[0].message


def test_f1_deprecated_unused_label_states_ceiling():
    """Deprecated + unused is Low on its own; in dev scope the
    Medium cap never bound it, so the label is a ceiling. Used
    in dev scope is High capped to Medium and says so."""
    unused = future._findings_for_dep(
        dep("request", "^2.88.0", "package.json", scope="dev"),
        False, None)
    assert unused[0].severity == "Low"
    assert "[dev-only dependency: severity ceiling Medium]" \
        in unused[0].message
    used = future._findings_for_dep(
        dep("request", "^2.88.0", "package.json", scope="dev"),
        True, None)
    assert used[0].severity == "Medium"
    assert "[dev-only dependency: severity capped at Medium]" \
        in used[0].message
