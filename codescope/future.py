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
import threading
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from pathlib import Path

from .config import (
    DEPRECATED_PACKAGES,
    NETWORK_TIMEOUT,
    REGISTRY_CACHE_TTL_SECONDS,
    REGISTRY_MAX_RETRIES,
    REGISTRY_RETRY_BACKOFF_SECONDS,
    REGISTRY_STAGE_BUDGET_SECONDS,
)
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
                 rel: str | None = None, scope: str = "runtime"):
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
        # Dependency scope: "runtime" (shipped), "dev" (devDependencies /
        # require-dev / dev-dependencies tables), or the path context of
        # the manifest itself ("test"/"docs"/"example"/"fixture", set in
        # parse_manifests). F1 severity is capped by scope — a deprecated
        # dev-only package is not a High future-error for the product
        # (2026-12-12 audit; same design as normalizer dependency scope).
        self.scope = scope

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
        scope = "dev" if section == "devDependencies" else "runtime"
        for name, spec in (data.get(section) or {}).items():
            version = None
            if isinstance(spec, str):
                m = re.search(r"(\d+(?:\.\d+){0,2})", spec)
                version = m.group(1) if m else None
            deps.append(Dependency(name, version, path.name, 0, scope=scope))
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


def _toml_dependency_tables(data: dict) -> list[tuple[dict, str]]:
    """Every ``dependencies`` / ``dev-dependencies`` /
    ``build-dependencies`` table in a TOML document, at any depth
    (covers ``[target.'cfg(...)'.dependencies]`` in Cargo.toml),
    each with its scope: dev/build tables are "dev", the rest
    "runtime"."""
    tables: list[tuple[dict, str]] = []
    wanted = {"dependencies", "dev-dependencies", "build-dependencies"}

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in wanted and isinstance(value, dict):
                    scope = "runtime" if key == "dependencies" else "dev"
                    tables.append((value, scope))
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
    for table, scope in _toml_dependency_tables(data):
        for name, spec in table.items():
            deps.append(Dependency(name, _version_from_spec(spec), path.name, 0,
                                   scope=scope))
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
            scope = "dev" if section == "require-dev" else "runtime"
            deps.append(Dependency(name, _version_from_spec(spec), path.name, 0,
                                   scope=scope))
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


def parse_manifests(root: Path, manifest_paths=None) -> list[Dependency]:
    """Parse every recognised manifest under root (any depth).

    A manifest inside a vendored tree (e.g. ``vendor/foo/Cargo.toml``)
    belongs to the vendored library, not to this project, so it is
    skipped — its dependencies are not this project's F1 findings.

    With *manifest_paths* given (the single-pass discovery result —
    relative paths), those are used instead of re-walking the tree
    once per manifest name.
    """
    from .vendored import is_vendored

    root = Path(root)
    deps: list[Dependency] = []
    if manifest_paths is None:
        by_name: dict[str, list[Path]] = {}
        for name in _MANIFEST_PARSERS:
            by_name[name] = _find_manifests(root, name)
    else:
        by_name = {name: [] for name in _MANIFEST_PARSERS}
        for rel in manifest_paths:
            rel_path = Path(rel)
            if rel_path.name in by_name:
                by_name[rel_path.name].append(root / rel_path)
    for name, parser in _MANIFEST_PARSERS.items():
        for path in by_name[name]:
            rel = path.relative_to(root).as_posix()
            if is_vendored(root, rel):
                continue
            new_deps = parser(path)
            # A manifest inside tests/docs/examples declares
            # non-production dependencies whatever section they are in.
            from .normalizer import path_context

            context = path_context(rel)
            for dep in new_deps:
                dep.rel = rel
                if context is not None:
                    dep.scope = context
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


def _compile_usage_patterns(pkg: str):
    """Compiled (patterns, plain) for one package, as :func:`is_used` uses.

    The import patterns match ``import NAME`` / ``from NAME`` /
    ``require('NAME')`` / ``from 'NAME'`` / ``import('NAME')``; the
    plain pattern is a word-boundary mention of the first import name.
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
    return patterns, plain


def _usage_matches(text: str, compiled) -> bool:
    """True if the compiled usage patterns for one package match *text*."""
    patterns, plain = compiled
    return any(p.search(text) for p in patterns) or bool(plain.search(text))


def scan_usage(root, files, deps, profiler=None) -> list[bool]:
    """Single-pass usage scan: read each source file ONCE, test ALL deps.

    The old :func:`is_used` re-read every source file once per
    dependency (105 deps x 3,031 files = 318k file reads on
    synth-big). This reads each file once and matches every
    dependency against that one text: a combined alternation over
    all import names prefilters each file (any exact match contains
    one of the names as a substring, so the prefilter can never
    miss), and only the candidate dependencies for that file get
    the full pattern check. Same results as calling :func:`is_used`
    per dependency — verified by the parity check on the samples
    and the synth fixtures.

    *files* are the scanned source files (relative Paths, manifests
    already excluded by the caller). Returns a ``used`` flag per
    dependency, aligned with *deps*. *profiler* records one
    ``dependency_usage_scan`` bucket (files = distinct files read,
    ``candidate_checks`` = exact (dep, file) checks actually run —
    the old bucket's ``files`` count was file *touches*).
    """
    import time as _time

    root = Path(root)
    t0 = _time.monotonic()
    compiled = []
    name_to_deps: dict[str, list[int]] = {}
    all_names: set[str] = set()
    for i, dep in enumerate(deps):
        compiled.append(_compile_usage_patterns(dep.name))
        for name in _import_names(dep.name):
            name_to_deps.setdefault(name, []).append(i)
            all_names.add(name)
    prefilter = None
    prefix_of: dict[str, list[str]] = {}
    if all_names:
        prefilter = re.compile(
            "|".join(re.escape(n) for n in
                     sorted(all_names, key=len, reverse=True)))
        # Prefix expansion: at one text position the alternation
        # reports only the longest matching name, but a shorter name
        # that is a prefix of it — followed by '-' or '.', i.e. a
        # word boundary — can still match exactly there (text
        # "foo-bar": dep "foo" matches ``\bfoo\b`` even though the
        # prefilter matched "foo-bar"). Expand each match to those
        # prefix names, so no candidate is ever missed. A prefix
        # followed by a word character cannot match (no boundary),
        # so it needs no expansion.
        for longer in all_names:
            for shorter in all_names:
                if shorter != longer and longer.startswith(shorter) \
                        and longer[len(shorter)] in "-.":
                    prefix_of.setdefault(longer, []).append(shorter)
    used = [False] * len(deps)
    remaining = len(deps)
    candidate_checks = 0
    for rel in files:
        if remaining == 0:
            break  # every dependency already found used
        if Path(rel).name in MANIFEST_FILENAMES:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if prefilter is None:
            continue
        matched = {m.group(0) for m in prefilter.finditer(text)}
        if not matched:
            continue
        candidates: set[int] = set()
        for name in matched:
            candidates.update(name_to_deps.get(name, ()))
            for extra in prefix_of.get(name, ()):
                candidates.update(name_to_deps.get(extra, ()))
        for i in candidates:
            if used[i]:
                continue
            candidate_checks += 1
            if _usage_matches(text, compiled[i]):
                used[i] = True
                remaining -= 1
    if profiler is not None:
        profiler.add("dependency_usage_scan",
                     (_time.monotonic() - t0) * 1000.0,
                     files=len(files), candidate_checks=candidate_checks)
    return used


def is_used(pkg: str, files: list[Path], root: Path) -> bool:
    """True if any source file imports/requires the package (text search).

    Manifest files (requirements.txt, package.json, ...) are excluded:
    the package name in its own manifest line is not usage in code.
    """
    patterns, plain = _compile_usage_patterns(pkg)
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

def _proxy_config() -> tuple[str, int, str | None] | None:
    """Egress-proxy config from the environment, or None.

    This VM reaches the internet only through an egress proxy
    (``https_proxy`` / ``http_proxy``, with credentials in the URL).
    :func:`urllib.request.urlopen` honours those variables; a raw
    ``http.client`` connection does NOT — connecting directly fails
    with an SSL error and every registry lookup silently fails open.
    Returns ``(proxy_host, proxy_port, proxy_authorization_header)``.
    """
    import base64
    import os
    import urllib.parse

    raw = (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
           or os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY"))
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname:
        return None
    auth = None
    if parsed.username:
        import urllib.parse as _up

        user = _up.unquote(parsed.username)
        password = _up.unquote(parsed.password or "")
        auth = "Basic " + base64.b64encode(
            f"{user}:{password}".encode("utf-8")).decode("ascii")
    return (parsed.hostname, parsed.port or 3128, auth)


def _http_get_json(url: str, timeout: int = NETWORK_TIMEOUT) -> dict | list | None:
    """GET JSON with connection reuse + bounded exponential-backoff retries.

    Connections are pooled per worker thread and host (``threading.local``:
    each pool thread keeps its own ``HTTPSConnection`` per host, so
    parallel lookups to the same registry genuinely overlap while a
    connection is still reused across that thread's lookups instead
    of a fresh TLS handshake per package). A dropped connection is
    discarded and the request retried on a fresh one. Retries are
    bounded (``REGISTRY_MAX_RETRIES``, backoff
    ``REGISTRY_RETRY_BACKOFF_SECONDS * 2**attempt``); a 404 returns
    None at once (the package does not exist — retrying cannot help),
    and a lookup that still fails returns None — fail open, as
    before. Never raises for a registry problem.
    """
    import http.client
    import urllib.parse

    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    tls = _THREAD_LOCAL
    conns = getattr(tls, "conns", None)
    if conns is None:
        conns = tls.conns = {}
    proxy = _proxy_config()
    attempts = REGISTRY_MAX_RETRIES + 1
    last_exc: Exception | None = None
    for attempt in range(attempts):
        conn = conns.get(host)
        if conn is None:
            if proxy is not None:
                # The constructor host is the PROXY; set_tunnel names
                # the destination (http.client docs: "the host passed
                # to the constructor is used as a proxy server that
                # relays all communication to the endpoint passed to
                # set_tunnel"). Reversing them connects straight to
                # the registry, which this sandbox blocks.
                conn = http.client.HTTPSConnection(
                    proxy[0], proxy[1], timeout=timeout)
                headers = {}
                if proxy[2]:
                    headers["Proxy-Authorization"] = proxy[2]
                conn.set_tunnel(host, 443,
                                headers=headers or None)
            else:
                conn = http.client.HTTPSConnection(host, timeout=timeout)
            conns[host] = conn
        try:
            conn.request("GET", path,
                         headers={"User-Agent": "CodeScope/0.1"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 404:
                return None
            if resp.status in (429, 500, 502, 503, 504):
                raise urllib.error.HTTPError(
                    url, resp.status, resp.reason, None, None)
            if resp.status != 200:
                return None
            return json.loads(body.decode("utf-8", errors="replace"))
        except (urllib.error.HTTPError, http.client.HTTPException,
                TimeoutError, OSError,
                json.JSONDecodeError) as exc:
            last_exc = exc
            # A failed connection is unusable — drop it so the retry
            # (if any) opens a fresh one.
            try:
                conn.close()
            except OSError:
                pass
            conns.pop(host, None)
            if attempt + 1 >= attempts:
                break
            # 404s return above; everything else is worth one more try.
            if isinstance(exc, json.JSONDecodeError):
                break
            delay = min(REGISTRY_RETRY_BACKOFF_SECONDS * (2 ** attempt), 10.0)
            time.sleep(delay)
    logger.warning("registry lookup failed for %s: %s", url, last_exc)
    return None


# Thread-local pooled HTTPS connections (see _http_get_json).
_THREAD_LOCAL = threading.local()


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


def detect_runtime_versions(root: Path, manifest_paths=None) -> list[tuple[str, str, str]]:
    """Detect runtime versions from well-known files (best effort).

    Returns [(product, release, manifest_rel_path)] e.g.
    [("python", "3.9", ".python-version")]. The path is relative to
    the project root, so it stays correct when the project lives
    under a wrapper directory. With *manifest_paths* given (the
    single-pass discovery result), those are searched instead of
    re-walking the tree.
    """
    found: list[tuple[str, str, str]] = []
    if manifest_paths is None:
        py_versions = _find_manifests(root, ".python-version")
        pkg_jsons = _find_manifests(root, "package.json")
    else:
        py_versions = [root / Path(p) for p in manifest_paths
                       if Path(p).name == ".python-version"]
        pkg_jsons = [root / Path(p) for p in manifest_paths
                     if Path(p).name == "package.json"]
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

# Per-registry concurrency caps for the parallel lookup stage: the
# registries are independent services, so lookups overlap, but each
# registry gets at most this many in flight at once (PyPI/npm are
# the ones with rate limits worth respecting).
_REGISTRY_CONCURRENCY = {
    "pypi": 4, "npm": 4, "crates": 4, "rubygems": 4, "packagist": 4,
}
# Threads in the lookup pool (lookups are network / subprocess bound,
# so they overlap; the caps above bind each registry separately).
_REGISTRY_MAX_WORKERS = 8


def _registry_lookup_for(dep: Dependency):
    """(lookup_fn, ecosystem) for a dependency's manifest, or (None, None).

    pom.xml / go.mod have no registry client yet, so outdated/stale
    checks for Java/Go dependencies fail open — only the
    deprecated-list check can fire for them.
    """
    if dep.manifest == "package.json":
        return npm_info, "npm"
    if dep.manifest in ("requirements.txt", "pyproject.toml"):
        return pypi_info, "pypi"
    if dep.manifest == "Cargo.toml":
        return crates_info, "crates"
    if dep.manifest == "Gemfile":
        return rubygems_info, "rubygems"
    if dep.manifest == "composer.json":
        return packagist_info, "packagist"
    return None, None


def lookup_registries_parallel(deps, profiler=None, cache=None):
    """Look up every dependency's registry info in parallel.

    Returns ``(infos, incomplete, budget_skipped)`` where ``infos``
    is a per-dep dict-or-None aligned with *deps* (None = no client
    for that ecosystem, or the lookup failed — fail open, as before),
    ``incomplete`` counts lookups that were attempted but returned
    nothing (registry offline / timed out), and ``budget_skipped``
    counts lookups not started before the overall stage budget
    (``REGISTRY_STAGE_BUDGET_SECONDS``) ran out. Lookups run in a
    thread pool (network / subprocess bound, so they genuinely
    overlap) with a per-registry concurrency cap. *profiler*
    records one ``dependency_registry_<ecosystem>`` bucket per
    ecosystem, with a ``lookups`` count and an ``incomplete`` count
    (recorded from the main thread — the profiler's buckets are not
    thread-safe to update from workers).

    Deduplication (Phase 8): the same package listed in several
    manifests (or twice in one) is looked up ONCE per stage — the
    result is shared across every dependency row for it. With
    *cache* (a :class:`codescope.cache.Cache`) a lookup first
    consults the persistent TTL cache keyed by
    ``(ecosystem, package, version)``; a fresh entry means no
    network call at all, and a successful fresh lookup is stored
    (failures are never cached — an offline registry must not poison
    later scans). A registry that is offline degrades gracefully:
    its lookups return None and are reported incomplete, never
    blocking the scan.
    """
    import time as _time
    from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

    semaphores = {
        eco: threading.Semaphore(cap)
        for eco, cap in _REGISTRY_CONCURRENCY.items()
    }
    infos: list[dict | None] = [None] * len(deps)
    incomplete = 0
    budget_skipped = 0
    timings: dict[str, list] = {}
    # (ecosystem, package) -> [dep indices sharing this lookup].
    # The version is part of the cache key, not of the lookup: the
    # registry answer (latest version, deprecation, last release)
    # does not depend on the pinned version, so rows pinning
    # different versions of the same package share one lookup, while
    # the persistent cache still keys each stored answer by the
    # (ecosystem, package, version) triple the spec requires.
    groups: dict[tuple[str, str], list[int]] = {}
    group_order: list[tuple[str, str]] = []
    for i, dep in enumerate(deps):
        lookup, eco = _registry_lookup_for(dep)
        if lookup is None:
            continue
        key = (eco, dep.name)
        if key not in groups:
            groups[key] = []
            group_order.append(key)
        groups[key].append(i)

    def _run(key: tuple[str, str]):
        eco, name = key
        indices = groups[key]
        # Persistent TTL cache first (one representative version —
        # the first row's pin — for the lookup; every row's own
        # version is still the key its answer is stored under).
        if cache is not None:
            cached = cache.registry_lookup(eco, name, deps[indices[0]].version)
            if cached is not None:
                return key, cached, eco, 0.0, True
        lookup, _eco = _registry_lookup_for(deps[indices[0]])
        t0 = _time.monotonic()
        with semaphores[eco]:
            result = lookup(name)
        elapsed = (_time.monotonic() - t0) * 1000.0
        if cache is not None and result is not None:
            for i in indices:
                cache.registry_store(eco, name, deps[i].version, result)
        return key, result, eco, elapsed, False

    deadline = _time.monotonic() + REGISTRY_STAGE_BUDGET_SECONDS
    with ThreadPoolExecutor(max_workers=_REGISTRY_MAX_WORKERS) as pool:
        futures = {
            pool.submit(_run, key): key for key in group_order
        }
        pending = set(futures)
        while pending:
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                break
            done, pending = wait(pending, timeout=remaining,
                                 return_when=FIRST_COMPLETED)
            for fut in done:
                try:
                    key, result, eco, elapsed, _from_cache = fut.result()
                except Exception as exc:  # lookup raised: fail open
                    logger.warning("registry lookup failed: %s", exc)
                    key = futures[fut]
                    result, eco, elapsed = None, key[0], 0.0
                for i in groups[key]:
                    infos[i] = result
                timings.setdefault(eco, []).append(
                    (elapsed, result is None, len(groups[key])))
        for fut in pending:
            fut.cancel()
            budget_skipped += len(groups[futures[fut]])
    for eco, entries in timings.items():
        # ``incomplete`` counts dependencies (not groups): the warning
        # reports "incomplete for X of N dependencies".
        incomplete += sum(n for _e, failed, n in entries if failed)
        if profiler is not None:
            profiler.add(f"dependency_registry_{eco}",
                         sum(e for e, _f, _n in entries),
                         lookups=len(entries),
                         incomplete=sum(n for _e, f, n in entries if f))
    return infos, incomplete, budget_skipped


def check_dependencies(root, files, profiler=None, warnings=None,
                       manifest_paths=None, cache=None, project_id=None) -> list[Finding]:
    """Check every manifest dependency; return F1 findings.

    ``root`` is the working-copy root (Path or str); ``files`` is the list of
    scanned source files (relative Paths, as returned by input.discover_files).
    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records ``dependency_manifest_parsing`` (one stage),
    ``dependency_usage_scan`` (one single-pass scan — see
    :func:`scan_usage`),
    ``dependency_registry_<ecosystem>`` (accumulated lookup time per
    ecosystem, with a ``lookups`` count and an ``incomplete`` count) and
    ``dependency_runtime_eol`` (one stage). Passing no profiler
    changes nothing about the findings.
    *warnings* (optional list) receives one entry when registry
    lookups were incomplete (registry offline / timed out / stage
    budget reached): the outdated / stale checks could not run for
    those dependencies, and the scan degrades gracefully instead of
    blocking. Passing no list changes nothing about the findings.
    *cache* (optional :class:`codescope.cache.Cache`, Phase 8) is the
    persistent TTL registry cache: fresh entries are reused without
    a network call, successful lookups are stored. With *project_id*
    given, a manifest change also purges the cached registry answers
    of dependencies that are no longer listed, and the current
    dependency set is recorded for the next scan.
    """
    root = Path(root)
    findings: list[Finding] = []
    if profiler is None:
        deps = parse_manifests(root, manifest_paths=manifest_paths)
    else:
        with profiler.stage("dependency_manifest_parsing") as st:
            deps = parse_manifests(root, manifest_paths=manifest_paths)
            st.findings = len(deps)
            st.meta["dependencies"] = len(deps)
    if not deps:
        return findings

    # Manifest-change invalidation (Phase 8): dependencies removed
    # from every manifest since the last scan of this project lose
    # their cached registry answers — a removed package's stale
    # "latest version" must not survive its removal.
    if cache is not None and project_id is not None:
        current = {
            (_registry_lookup_for(dep)[1] or "unknown", dep.name)
            for dep in deps
        }
        previous = cache.manifest_deps(project_id)
        if previous is not None:
            removed = previous - current
            if removed:
                by_eco: dict[str, set[str]] = {}
                for eco, name in removed:
                    by_eco.setdefault(eco, set()).add(name)
                for eco, names in by_eco.items():
                    cache.registry_purge_packages(eco, names)
        cache.store_manifest_deps(project_id, current)

    # Manifest files are excluded from the usage search: a package name
    # in its own manifest line is not usage in code (see is_used()).
    source_files = [Path(f) for f in files
                    if Path(f).name not in MANIFEST_FILENAMES]
    # One pass over the source files for ALL dependencies (was one
    # re-read of every file per dependency).
    used = scan_usage(root, source_files, deps, profiler=profiler)
    # Registry lookups in parallel, with per-registry caps and an
    # overall stage budget (was one blocking lookup per dependency,
    # in turn).
    infos, incomplete, budget_skipped = lookup_registries_parallel(
        deps, profiler=profiler, cache=cache)
    if (incomplete or budget_skipped) and warnings is not None:
        warnings.append(
            f"Dependency registry checks incomplete for "
            f"{incomplete + budget_skipped} of {len(deps)} dependencies"
            + (f" ({budget_skipped} skipped: registry stage budget of "
               f"{REGISTRY_STAGE_BUDGET_SECONDS}s reached)"
               if budget_skipped else " (registry offline or timed out)")
            + "; outdated / stale checks were skipped for those."
        )
    for dep, is_used_flag, info in zip(deps, used, infos):
        findings.extend(_findings_for_dep(dep, is_used_flag, info))

    # Runtime EOL (Python / Node) when a version is detectable.
    if profiler is None:
        runtime = detect_runtime_versions(root, manifest_paths=manifest_paths)
    else:
        with profiler.stage("dependency_runtime_eol") as st:
            runtime = detect_runtime_versions(root, manifest_paths=manifest_paths)
            st.meta["runtimes"] = len(runtime)
    for product, release, manifest_rel in runtime:
        info = _eol_info_cached(product, release, cache=cache)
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


def _eol_info_cached(product: str, release: str, cache=None) -> dict | None:
    """endoflife.date lookup, via the TTL registry cache when given.

    Cached under ecosystem ``"eol"`` (same TTL as the registries);
    failures are never cached.
    """
    if cache is not None:
        cached = cache.registry_lookup("eol", product, release)
        if cached is not None:
            return cached
    info = eol_info(product, release)
    if cache is not None and info is not None:
        cache.registry_store("eol", product, release, info)
    return info


def _check_one(root: Path, dep: Dependency, files: list[Path],
               profiler=None) -> list[Finding]:
    """Check one dependency (sequential path, kept for compatibility).

    New code uses :func:`scan_usage` + :func:`lookup_registries_parallel`
    + :func:`_findings_for_dep` instead; this wrapper preserves the old
    per-dependency behaviour (including its profiler buckets) for
    direct callers.
    """
    import time as _time

    name = dep.name
    if profiler is None:
        used = is_used(name, files, root)
    else:
        _t0 = _time.monotonic()
        used = is_used(name, files, root)
        profiler.add("dependency_usage_scan",
                     (_time.monotonic() - _t0) * 1000.0,
                     files=len(files), lookups=1)
    lookup, ecosystem = _registry_lookup_for(dep)
    info: dict | None = None
    if lookup is not None:
        if profiler is None:
            info = lookup(name)
        else:
            _t0 = _time.monotonic()
            info = lookup(name)
            profiler.add(f"dependency_registry_{ecosystem}",
                         (_time.monotonic() - _t0) * 1000.0, lookups=1,
                         incomplete=1 if info is None else 0)
    return _findings_for_dep(dep, used, info)


def _findings_for_dep(dep: Dependency, used: bool,
                      info: dict | None) -> list[Finding]:
    """F1 findings for one dependency, given its usage flag and registry info.

    ``info`` is None when the ecosystem has no registry client
    (pom.xml / go.mod) or the lookup failed — both fail open, as
    before: only the deprecated-list check can fire without registry
    data. ``used`` is False only when the package is listed but never
    imported in the scanned code (deprecated AND actually used is
    what fires High).
    """
    name = dep.name
    key = _norm(name)
    # Scope cap (see Dependency.scope): dev-only -> Medium at most,
    # test/docs/example/fixture -> Low. Runtime keeps full severity.
    scope_cap = {"dev": "Medium", "test": "Low", "docs": "Low",
                 "example": "Low", "fixture": "Low"}.get(
                     getattr(dep, "scope", "runtime"))
    _rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

    def capped(severity: str) -> str:
        if scope_cap is None or _rank[severity] <= _rank[scope_cap]:
            return severity
        return scope_cap

    replacement = KNOWN_DEPRECATED.get(key) or KNOWN_DEPRECATED.get(name)
    findings: list[Finding] = []
    deprecated_msg: str | None = None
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
                severity=capped("High"), file=dep.rel, line=dep.line, col=0,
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
            severity=capped("High"), file=dep.rel, line=dep.line, col=0,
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
                severity=capped("Medium"), file=dep.rel, line=dep.line, col=0,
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
            severity=capped("Medium"), file=dep.rel, line=dep.line, col=0,
            message=f"'{name}' ({dep.version}) has had no release in over "
                    f"2 years and may become unsupported.",
            fix=f"Check for a maintained fork or replacement for '{name}'.",
            safe_fix=False,
        ))
    return findings
