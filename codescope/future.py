"""CodeScope — future-error dependency checks (F1).

Parses dependency manifests, checks each pinned dependency against its
registry and endoflife.date, and reports deprecated / yanked / EOL /
outdated packages as F1 findings.

Rules (DESIGN.md): a deprecated package is a future-error only when it is
actually used in the scanned code. Network calls fail OPEN: any network
error means no finding for that dependency, just a logged warning.
Never installs anything from the scanned project.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from pathlib import Path

from .config import DEPRECATED_PACKAGES, NETWORK_TIMEOUT
from .models import Finding

logger = logging.getLogger(__name__)

# In-code fallback for well-known dead packages, so the check still works
# fully offline. Values are the suggested replacement.
DEAD_PACKAGES = {
    "moment": "date-fns",
    "request": "node-fetch or axios",
    "node-sass": "sass",
    "nose": "pytest",
    "pycrypto": "pycryptodome",
    "gulp-util": "gulp's built-in utilities (vinyl, fancy-log)",
    "flask-script": "Flask's built-in CLI (flask command)",
    "mock": "unittest.mock (Python standard library)",
    "futures": "concurrent.futures (Python standard library)",
    "enum34": "enum (Python standard library)",
}

# Curated deprecated list from config wins; the offline fallback fills gaps.
KNOWN_DEPRECATED = {**DEAD_PACKAGES, **DEPRECATED_PACKAGES}

# Import-name overrides: the name used in code differs from the package name.
IMPORT_ALIASES = {
    "pycrypto": ["Crypto"],
    "pillow": ["PIL"],
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
    "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"],
    "opencv-python": ["cv2"],
}

STALE_YEARS = 2  # no release in >2 years counts as stale (Medium)


def _norm(name: str) -> str:
    """Normalise a package name for comparison (PEP 503 style)."""
    return re.sub(r"[-_.]+", "-", name).lower()


class Dependency:
    """One pinned dependency found in a manifest file."""

    def __init__(self, name: str, version: str | None, manifest: str, line: int = 0,
                 rel: str | None = None):
        self.name = name
        self.version = version
        # Bare manifest filename ("requirements.txt"): the ecosystem
        # discriminator in _check_one keys off this.
        self.manifest = manifest
        self.line = line
        # Path of the manifest relative to the project root
        # ("requirements.txt", or "sample-deps/requirements.txt" when
        # the project lives under a wrapper directory): the file a
        # finding points at. Defaults to the bare filename.
        self.rel = rel or manifest

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Dependency({self.name!r}, {self.version!r}, {self.manifest!r})"


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(?:==|~=|>=|<=|>|<|!=)?\s*"
    r"([0-9][A-Za-z0-9_.\-+*]*)?"
)


def parse_requirements(path: Path) -> list[Dependency]:
    """Parse a requirements.txt (name==version lines, best effort)."""
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("cannot read %s: %s", path, exc)
        return deps
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "-", "git+", "http://", "https://")):
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, _extras, version = m.groups()
        deps.append(Dependency(name, version, path.name, lineno))
    return deps


def parse_package_json(path: Path) -> list[Dependency]:
    """Parse package.json dependencies + devDependencies."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return deps
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            version = None
            if isinstance(spec, str):
                m = re.search(r"(\d+(?:\.\d+){0,2})", spec)
                version = m.group(1) if m else None
            deps.append(Dependency(name, version, path.name, 0))
    return deps


def parse_pom(path: Path) -> list[Dependency]:
    """Parse pom.xml dependencies (artifactId/version, best effort)."""
    deps: list[Dependency] = []
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return deps
    root = tree.getroot()
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    properties = {
        (child.tag[len(ns):] if child.tag.startswith(ns) else child.tag): (
            child.text or ""
        )
        for child in root.find(f"{ns}properties") or []
    }

    def _resolve(value: str | None) -> str | None:
        if not value:
            return None
        m = re.fullmatch(r"\$\{([^}]+)\}", value.strip())
        if m:
            return properties.get(m.group(1), value)
        return value

    for dep in root.iter(f"{ns}dependency"):
        artifact = dep.find(f"{ns}artifactId")
        version_el = dep.find(f"{ns}version")
        if artifact is None or not artifact.text:
            continue
        group = dep.find(f"{ns}groupId")
        name = artifact.text.strip()
        if group is not None and group.text:
            name = f"{group.text.strip()}:{name}"
        deps.append(
            Dependency(name, _resolve(version_el.text if version_el is not None else None),
                       path.name, 0)
        )
    return deps


_GO_REQUIRE_RE = re.compile(r"^\s*([^\s]+)\s+v?([0-9][^\s]*)")


def parse_go_mod(path: Path) -> list[Dependency]:
    """Parse go.mod require lines (single-line and block form)."""
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("cannot read %s: %s", path, exc)
        return deps
    in_block = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require ") or in_block:
            body = line[len("require "):] if line.startswith("require ") else line
            m = _GO_REQUIRE_RE.match(body)
            if m:
                deps.append(Dependency(m.group(1), m.group(2), path.name, lineno))
    return deps


def _version_from_spec(spec) -> str | None:
    """First version number in a spec string (``^2.0``, ``~> 1.2``,
    ``>=2.0,<3``) or in a table with a ``version`` key."""
    if isinstance(spec, dict):
        return _version_from_spec(spec.get("version"))
    if not isinstance(spec, str):
        return None
    m = re.search(r"(\d+(?:\.\d+){0,2})", spec)
    return m.group(1) if m else None


def _load_toml(path: Path) -> dict:
    """Parse a TOML file, returning {} (with a warning) on failure."""
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return {}


def parse_pyproject(path: Path) -> list[Dependency]:
    """Parse pyproject.toml ``[project] dependencies`` and
    ``[project.optional-dependencies]`` (PEP 508 strings).

    Modern Python projects (jinja, and most new ones) declare
    dependencies ONLY here — there is no requirements.txt — so
    without this parser F1 saw no dependencies at all for them.
    Versions come from the first ``==``/``>=``/``~=``/``>`` pin in
    each requirement string.
    """
    deps: list[Dependency] = []
    data = _load_toml(path)
    project = data.get("project") or {}
    for req in project.get("dependencies") or []:
        if not isinstance(req, str):
            continue
        # Strip an environment marker first: `foo; python_version <
        # "3.9"` has no pin, and the marker's version must not be
        # read as the pinned version.
        req = req.split(";", 1)[0]
        name = re.split(r"[<>=!~\s\[]", req, maxsplit=1)[0].strip()
        if name:
            deps.append(Dependency(name, _version_from_spec(req), path.name, 0))
    for _group, reqs in (project.get("optional-dependencies") or {}).items():
        for req in reqs or []:
            if not isinstance(req, str):
                continue
            req = req.split(";", 1)[0]
            name = re.split(r"[<>=!~\s\[]", req, maxsplit=1)[0].strip()
            if name:
                deps.append(Dependency(name, _version_from_spec(req), path.name, 0))
    return deps


def _toml_dependency_tables(data: dict) -> list[dict]:
    """Every ``dependencies`` / ``dev-dependencies`` /
    ``build-dependencies`` table in a TOML document, at any depth
    (covers ``[target.'cfg(...)'.dependencies]`` in Cargo.toml)."""
    tables: list[dict] = []
    wanted = {"dependencies", "dev-dependencies", "build-dependencies"}

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in wanted and isinstance(value, dict):
                    tables.append(value)
                else:
                    walk(value)

    walk(data)
    return tables


def parse_cargo(path: Path) -> list[Dependency]:
    """Parse Cargo.toml dependency tables (``name = "1.2"`` or
    ``name = { version = "1.2", ... }``).

    Outdated/stale checks use the crates.io registry client
    (``crates_info``); a listed deprecated crate that is used still
    fires High via the deprecated-list check.
    """
    deps: list[Dependency] = []
    data = _load_toml(path)
    for table in _toml_dependency_tables(data):
        for name, spec in table.items():
            deps.append(Dependency(name, _version_from_spec(spec), path.name, 0))
    return deps


_GEM_RE = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?""")


def parse_gemfile(path: Path) -> list[Dependency]:
    """Parse a Gemfile (``gem 'name', '~> 1.2'`` lines).

    Outdated/stale checks use the RubyGems registry client
    (``rubygems_info``).
    """
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("cannot read %s: %s", path, exc)
        return deps
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _GEM_RE.match(line)
        if not m:
            continue
        deps.append(Dependency(m.group(1), _version_from_spec(m.group(2)),
                               path.name, lineno))
    return deps


def parse_composer(path: Path) -> list[Dependency]:
    """Parse composer.json ``require`` + ``require-dev`` (same shape
    as package.json). Outdated/stale checks use the Packagist
    registry client (``packagist_info``); an abandoned package fires
    the deprecated check.
    """
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return deps
    for section in ("require", "require-dev"):
        for name, spec in (data.get(section) or {}).items():
            # Platform packages, not real dependencies.
            if name in ("php", "hhvm") or name.startswith(("ext-", "lib-")):
                continue
            deps.append(Dependency(name, _version_from_spec(spec), path.name, 0))
    return deps


_MANIFEST_PARSERS = {
    "requirements.txt": parse_requirements,
    "pyproject.toml": parse_pyproject,
    "package.json": parse_package_json,
    "pom.xml": parse_pom,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo,
    "Gemfile": parse_gemfile,
    "composer.json": parse_composer,
}


def _find_manifests(root: Path, name: str) -> list[Path]:
    """Paths of files called *name* anywhere under *root*.

    Manifests are usually at the project root, but a ZIP scan extracts
    to <work>/<project>/, so they sit one folder down — the old
    root-only lookup silently found no dependencies at all in a zipped
    project and F1 reported nothing. Excluded directories (caches,
    venvs, node_modules) are never searched.
    """
    from .config import EXCLUDE_DIRS

    found: list[Path] = []
    for path in sorted(root.rglob(name)):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        found.append(path)
    return found


def parse_manifests(root: Path) -> list[Dependency]:
    """Parse every recognised manifest under root (any depth).

    A manifest inside a vendored tree (e.g. ``vendor/foo/Cargo.toml``)
    belongs to the vendored library, not to this project, so it is
    skipped — its dependencies are not this project's F1 findings.
    """
    from .vendored import is_vendored

    root = Path(root)
    deps: list[Dependency] = []
    for name, parser in _MANIFEST_PARSERS.items():
        for path in _find_manifests(root, name):
            rel = path.relative_to(root).as_posix()
            if is_vendored(root, rel):
                continue
            new_deps = parser(path)
            for dep in new_deps:
                dep.rel = rel
            deps.extend(new_deps)
    return deps


# ---------------------------------------------------------------------------
# Usage detection — is the package actually imported/required in the code?
# ---------------------------------------------------------------------------

# Manifest files are never source code: a package name appearing in its
# own manifest line must not count as the package being "used" in code.
# is_used() searches only real source files, never these.
MANIFEST_FILENAMES = {
    "requirements.txt", "package.json", "package-lock.json", "pom.xml",
    "go.mod", "Cargo.toml", "pyproject.toml", "Gemfile", "composer.json",
}


def _import_names(pkg: str) -> list[str]:
    """Code-side names a package may be imported under."""
    base = pkg.split(":")[-1]  # Maven "group:artifact" -> artifact
    names = [base, base.replace("-", "_"), base.replace("-", "")]
    names.extend(IMPORT_ALIASES.get(_norm(pkg), []))
    return sorted(set(names))


def is_used(pkg: str, files: list[Path], root: Path) -> bool:
    """True if any source file imports/requires the package (text search).

    Manifest files (requirements.txt, package.json, ...) are excluded:
    the package name in its own manifest line is not usage in code.
    """
    patterns = []
    for name in _import_names(pkg):
        escaped = re.escape(name)
        patterns.append(
            re.compile(
                rf"(?:^|\s)(?:import\s+{escaped}\b|from\s+{escaped}\b|"
                rf"require\(\s*['\"]{escaped}['\"]|from\s+['\"]{escaped}['\"]|"
                rf"import\s*\(\s*['\"]{escaped}['\"])",
                re.MULTILINE,
            )
        )
    # Fall back to a plain word-boundary mention for packages whose import
    # name is the package name itself (covers e.g. `import nose`).
    plain = re.compile(rf"\b{re.escape(_import_names(pkg)[0])}\b")
    for rel in files:
        # Skip manifests: a package listed in requirements.txt /
        # package.json mentions its own name there, which is not an
        # import or any other use in real source code.
        if Path(rel).name in MANIFEST_FILENAMES:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if any(p.search(text) for p in patterns) or plain.search(text):
            return True
    return False


# ---------------------------------------------------------------------------
# Registry / EOL lookups — all fail OPEN (return None, log a warning)
# ---------------------------------------------------------------------------

def _http_get_json(url: str, timeout: int = NETWORK_TIMEOUT) -> dict | list | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CodeScope/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            json.JSONDecodeError, OSError) as exc:
        logger.warning("registry lookup failed for %s: %s", url, exc)
        return None


def pypi_info(pkg: str) -> dict | None:
    """PyPI JSON: latest version, yanked flag, last release date."""
    data = _http_get_json(f"https://pypi.org/pypi/{_norm(pkg)}/json")
    if not data:
        return None
    info = data.get("info") or {}
    releases = data.get("releases") or {}
    latest = info.get("version")
    last_date = None
    yanked = False
    if latest and releases.get(latest):
        for entry in releases[latest]:
            if entry.get("yanked"):
                yanked = True
            if entry.get("upload_time_iso_8601"):
                last_date = entry["upload_time_iso_8601"]
    if last_date is None:
        # Fall back to the newest upload time across all releases.
        dates = [
            e.get("upload_time_iso_8601")
            for rel in releases.values() for e in rel
            if e.get("upload_time_iso_8601")
        ]
        last_date = max(dates) if dates else None
    return {"latest": latest, "yanked": yanked, "last_release": last_date}


def npm_info(pkg: str) -> dict | None:
    """npm registry fields via `npm view` (only if npm exists)."""
    npm = shutil.which("npm")
    if not npm:
        logger.warning("npm not found; skipping npm lookup for %s", pkg)
        return None
    try:
        proc = subprocess.run(
            [npm, "view", pkg, "deprecated", "version", "time", "--json"],
            capture_output=True, text=True, timeout=15,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("npm view failed for %s: %s", pkg, exc)
        return None
    if proc.returncode != 0:
        logger.warning("npm view failed for %s: %s", pkg, proc.stderr.strip())
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        logger.warning("npm view returned unparseable JSON for %s", pkg)
        return None
    deprecated = data.get("deprecated")
    if isinstance(deprecated, str) and not deprecated.strip():
        deprecated = None
    times = data.get("time") or {}
    last_date = None
    if isinstance(times, dict):
        dates = [v for k, v in times.items() if k not in ("created", "modified")]
        last_date = max(dates) if dates else None
    return {
        "latest": data.get("version"),
        "deprecated": deprecated,
        "last_release": last_date,
    }


def crates_info(pkg: str) -> dict | None:
    """crates.io: latest stable version + last release date.

    Free public API, no auth (``GET /api/v1/crates/{name}``). One
    call per crate; ``max_stable_version`` skips prereleases.
    Yanked status needs a second per-version call, so it is not
    checked here — the outdated/stale checks below are the ones
    that fire for Cargo dependencies.
    """
    data = _http_get_json(f"https://crates.io/api/v1/crates/{_norm(pkg)}")
    if not isinstance(data, dict):
        return None
    crate = data.get("crate") or {}
    latest = crate.get("max_stable_version") or crate.get("max_version")
    return {
        "latest": latest,
        "yanked": False,
        "last_release": crate.get("updated_at"),
    }


def rubygems_info(pkg: str) -> dict | None:
    """RubyGems versions API: newest non-prerelease version + date.

    Free public API, no auth (``GET /api/v1/versions/{gem}.json``).
    The list comes newest-first; prereleases are skipped. Gem names
    keep their underscores (``_norm`` would mangle them into dashes),
    so the name is used as written, lowercased only.
    """
    data = _http_get_json(
        f"https://rubygems.org/api/v1/versions/{pkg.lower()}.json")
    if not isinstance(data, list):
        return None
    for entry in data:
        if not isinstance(entry, dict) or entry.get("prerelease"):
            continue
        number = entry.get("number")
        if number:
            return {
                "latest": str(number),
                "yanked": False,
                "last_release": entry.get("created_at"),
            }
    return None


def packagist_info(pkg: str) -> dict | None:
    """Packagist p2 API: newest stable version + date; abandoned flag.

    Free public API, no auth (``GET /p2/{vendor}/{package}.json``).
    The versions list comes newest-first; ``dev-*`` and other
    non-numeric versions are skipped, and ``version_normalized``
    (``4.16.0.0``) is used when present. An ``abandoned`` value
    (a replacement package name, or true) is reported as
    ``deprecated`` so the deprecated check below can fire on it.
    """
    data = _http_get_json(f"https://repo.packagist.org/p2/{pkg.lower()}.json")
    if not isinstance(data, dict):
        return None
    versions = (data.get("packages") or {}).get(pkg.lower()) or []
    for entry in versions:
        if not isinstance(entry, dict):
            continue
        # Prefer the plain version ("4.16.0") over the normalised one
        # ("4.16.0.0") for the message; either works for comparison.
        version = entry.get("version") or entry.get("version_normalized")
        if not version:
            continue
        version = str(version)
        if version.startswith("dev-"):
            continue
        if not re.match(r"^v?\d+(\.\d+)*$", version):
            version = entry.get("version_normalized") or ""
            version = str(version)
            if not re.match(r"^v?\d+(\.\d+)*$", version):
                continue
        info: dict = {
            "latest": version.lstrip("v"),
            "yanked": False,
            "last_release": entry.get("time"),
        }
        abandoned = entry.get("abandoned")
        if abandoned:
            if isinstance(abandoned, str):
                info["deprecated"] = (
                    f"Package abandoned; use {abandoned} instead.")
            else:
                info["deprecated"] = "Package abandoned."
        return info
    return None


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        try:
            return datetime.strptime(value[:10], "%Y-%m-%d").date()
        except ValueError:
            return None


def _is_stale(last_release: str | None) -> bool:
    d = _parse_date(last_release)
    return bool(d and (date.today() - d) > timedelta(days=365 * STALE_YEARS))


def _version_tuple(version: str | None) -> tuple[int, ...]:
    if not version:
        return ()
    # Packagist (and some crates) tag versions with a leading "v"
    # ("v4.16.0"); the "v" is not part of the number.
    version = str(version).lstrip("vV")
    parts = []
    for piece in re.split(r"[.\-+_]", version):
        m = re.match(r"(\d+)", piece)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)


def _major_behind(pinned: str | None, latest: str | None) -> bool:
    p, latest_v = _version_tuple(pinned), _version_tuple(latest)
    return bool(p and latest_v and latest_v[0] > p[0])


def eol_info(product: str, release: str) -> dict | None:
    """endoflife.date API for one runtime release (e.g. python 3.9)."""
    data = _http_get_json(
        f"https://endoflife.date/api/v1/products/{product}/{release}"
    )
    if not data:
        return None
    return {
        "is_eol": bool(data.get("isEol")),
        "eol_from": data.get("eolFrom"),
        "latest": data.get("latest"),
    }


def detect_runtime_versions(root: Path) -> list[tuple[str, str, str]]:
    """Detect runtime versions from well-known files (best effort).

    Returns [(product, release, manifest_rel_path)] e.g.
    [("python", "3.9", ".python-version")]. The path is relative to
    the project root, so it stays correct when the project lives
    under a wrapper directory.
    """
    found: list[tuple[str, str, str]] = []
    py_versions = _find_manifests(root, ".python-version")
    if py_versions:
        text = py_versions[0].read_text(encoding="utf-8", errors="replace").strip()
        m = re.match(r"(\d+\.\d+)", text)
        if m:
            found.append(("python", m.group(1),
                          py_versions[0].relative_to(root).as_posix()))
    pkg_jsons = _find_manifests(root, "package.json")
    if pkg_jsons:
        try:
            data = json.loads(pkg_jsons[0].read_text(encoding="utf-8", errors="replace"))
            engines = data.get("engines") or {}
            node = engines.get("node")
            if isinstance(node, str):
                m = re.search(r"(\d+)", node)
                if m:
                    found.append(("nodejs", m.group(1),
                                  pkg_jsons[0].relative_to(root).as_posix()))
        except (OSError, json.JSONDecodeError):
            pass
    return found


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def check_dependencies(root, files, profiler=None) -> list[Finding]:
    """Check every manifest dependency; return F1 findings.

    ``root`` is the working-copy root (Path or str); ``files`` is the list of
    scanned source files (relative Paths, as returned by input.discover_files).
    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records ``dependency_manifest_parsing`` (one stage),
    ``dependency_usage_scan`` (accumulated ``is_used`` time — the
    per-dependency re-read of every source file),
    ``dependency_registry_<ecosystem>`` (accumulated lookup time per
    ecosystem, with a ``lookups`` count) and
    ``dependency_runtime_eol`` (one stage). Passing no profiler
    changes nothing about the findings.
    """
    root = Path(root)
    findings: list[Finding] = []
    if profiler is None:
        deps = parse_manifests(root)
    else:
        with profiler.stage("dependency_manifest_parsing") as st:
            deps = parse_manifests(root)
            st.findings = len(deps)
            st.meta["dependencies"] = len(deps)
    if not deps:
        return findings

    # Manifest files are excluded from the usage search: a package name
    # in its own manifest line is not usage in code (see is_used()).
    source_files = [Path(f) for f in files
                    if Path(f).name not in MANIFEST_FILENAMES]
    for dep in deps:
        findings.extend(_check_one(root, dep, source_files, profiler=profiler))

    # Runtime EOL (Python / Node) when a version is detectable.
    if profiler is None:
        runtime = detect_runtime_versions(root)
    else:
        with profiler.stage("dependency_runtime_eol") as st:
            runtime = detect_runtime_versions(root)
            st.meta["runtimes"] = len(runtime)
    for product, release, manifest_rel in runtime:
        info = eol_info(product, release)
        if info and info["is_eol"]:
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity="High",
                file=manifest_rel,
                line=1, col=0,
                message=f"{product} {release} reached end of life "
                        f"({info['eol_from']}); it no longer receives security fixes.",
                fix=f"Upgrade to {product} {info['latest'] or 'a supported release'}.",
                safe_fix=False,
            ))
    return findings


def _check_one(root: Path, dep: Dependency, files: list[Path],
               profiler=None) -> list[Finding]:
    import time as _time

    name = dep.name
    key = _norm(name)
    if profiler is None:
        used = is_used(name, files, root)
    else:
        _t0 = _time.monotonic()
        used = is_used(name, files, root)
        profiler.add("dependency_usage_scan",
                     (_time.monotonic() - _t0) * 1000.0,
                     files=len(files), lookups=1)
    replacement = KNOWN_DEPRECATED.get(key) or KNOWN_DEPRECATED.get(name)
    findings: list[Finding] = []

    # Registry lookup per ecosystem, by manifest.
    info: dict | None = None
    deprecated_msg: str | None = None
    _lookup = None
    _ecosystem = None
    if dep.manifest == "package.json":
        _lookup, _ecosystem = npm_info, "npm"
    elif dep.manifest in ("requirements.txt", "pyproject.toml"):
        _lookup, _ecosystem = pypi_info, "pypi"
    elif dep.manifest == "Cargo.toml":
        _lookup, _ecosystem = crates_info, "crates"
    elif dep.manifest == "Gemfile":
        _lookup, _ecosystem = rubygems_info, "rubygems"
    elif dep.manifest == "composer.json":
        _lookup, _ecosystem = packagist_info, "packagist"
    # pom.xml / go.mod: no registry client yet, so outdated/stale
    # checks for Java/Go dependencies fail open — only the
    # deprecated-list check above can fire for them.
    if _lookup is not None:
        if profiler is None:
            info = _lookup(name)
        else:
            _t0 = _time.monotonic()
            info = _lookup(name)
            profiler.add(f"dependency_registry_{_ecosystem}",
                         (_time.monotonic() - _t0) * 1000.0, lookups=1)
    if info and info.get("deprecated"):
        deprecated_msg = str(info["deprecated"])

    latest = info.get("latest") if info else None
    yanked = bool(info.get("yanked")) if info else False
    last_release = info.get("last_release") if info else None

    is_deprecated = bool(replacement) or bool(deprecated_msg)
    stale = _is_stale(last_release)
    major_behind = _major_behind(dep.version, latest)

    if is_deprecated:
        if used:
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity="High", file=dep.rel, line=dep.line, col=0,
                message=f"Deprecated package '{name}'"
                        f"{f' (pinned {dep.version})' if dep.version else ''} "
                        f"is actually used in this project."
                        + (f" Registry note: {deprecated_msg}" if deprecated_msg else ""),
                fix=f"Replace '{name}' with {replacement or 'a maintained alternative'}.",
                safe_fix=False,
            ))
        else:
            # Listed but never imported: at most a Low warning. The
            # registry note still belongs in the message — it is the
            # reason the package is deprecated (e.g. abandoned on
            # Packagist), not just a name on a list.
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity="Low", file=dep.rel, line=dep.line, col=0,
                message=f"Deprecated package '{name}' is listed but never "
                        f"imported in the scanned code."
                        + (f" Registry note: {deprecated_msg}" if deprecated_msg else ""),
                fix=f"Remove '{name}' from {dep.rel}, or replace it with "
                    f"{replacement or 'a maintained alternative'} if it is used.",
                safe_fix=False,
            ))
        return findings

    if yanked and used:
        findings.append(Finding(
            tool="codescope", rule_id="F1", category="future-error",
            severity="High", file=dep.rel, line=dep.line, col=0,
            message=f"Version {dep.version} of '{name}' was yanked from the "
                    f"registry and is used in this project.",
            fix=f"Upgrade '{name}' to {latest or 'a non-yanked version'}.",
            safe_fix=True,
        ))
        return findings

    if latest and dep.version and _version_tuple(latest) > _version_tuple(dep.version):
        if major_behind or stale:
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="dependency",
                severity="Medium", file=dep.rel, line=dep.line, col=0,
                message=f"'{name}' is pinned at {dep.version} but {latest} "
                        f"is available"
                        + (" (a major version behind)" if major_behind else "")
                        + (" (no release in over 2 years)" if stale else "")
                        + ".",
                fix=f"Upgrade '{name}' to {latest}.",
                safe_fix=True,
            ))
        else:
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="dependency",
                severity="Low", file=dep.rel, line=dep.line, col=0,
                message=f"'{name}' is pinned at {dep.version}; {latest} "
                        f"is available.",
                fix=f"Upgrade '{name}' to {latest}.",
                safe_fix=True,
            ))
    elif stale and dep.version:
        findings.append(Finding(
            tool="codescope", rule_id="F1", category="dependency",
            severity="Medium", file=dep.rel, line=dep.line, col=0,
            message=f"'{name}' ({dep.version}) has had no release in over "
                    f"2 years and may become unsupported.",
            fix=f"Check for a maintained fork or replacement for '{name}'.",
            safe_fix=False,
        ))
    return findings
