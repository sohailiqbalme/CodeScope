# Pytest regression coverage for cache, future, input, rules, scanner, store, symbol_table.
# Fixtures supply the inputs. Tests return no value and report mismatches through assertions.
"""Cache + incremental rescan tests (speed programme, Phases 4/11/8, 2026-12-02).

- Phase 4: per-file content-hash cache (lookup / store / invalidation
  on config, code and project change / eviction), whole-project warm
  reuse, hit-rate reporting, restart persistence (SQLite, not memory).
- Phase 11: incremental rescan parity vs a clean full scan — 1-file
  change, deleted files, renamed files, resolved vs unresolved.
- Phase 8: persistent TTL registry cache, manifest-change
  invalidation, offline-registry degrade.
- Invariant: a cached per-file entry never holds a cross-file
  finding (the R3 messages are never stored verbatim).
"""
import json
import sqlite3
import time
import zipfile
from pathlib import Path

import pytest

from codescope import cache as cache_mod
from codescope import future, rules, scanner, store, symbol_table
from codescope import input as input_mod


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by _fixture, test_two_projects_never_share_cache. Inputs: root, name, text. Returns None.
# Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Called by test_incremental_parity_one_file_change, test_warm_scan_reuses_and_reports_hit_rate.
# Inputs: findings. Returns set.
def _finding_keys(findings) -> set:
    return {
        (f.tool, f.rule_id, f.file, f.line, f.message) for f in findings
    }


# Called by test_file_cache_eviction_lru, test_batched_store_flushes_all. Inputs: db_path. Returns
# cache_mod.Cache.
def _open_cache(db_path) -> cache_mod.Cache:
    conn = store.init_db(db_path)
    return cache_mod.Cache(conn)


# ---------------------------------------------------------------------------
# Phase 4 — cache unit behaviour
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_file_cache_lookup_store_and_content_invalidation(tmp_path):
    """A cached entry hits for identical bytes and misses when the
    content hash changes; a miss is recorded, not served stale."""
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    project = "proj-test"
    record = {"file": "a.py", "functions": [], "imports": []}
    findings = [{"tool": "codescope", "rule_id": "SYNTAX"}]
    cache.store_file(project, "a.py", "sha-aaa", 10, "python",
                     record, findings)
    hit = cache.lookup_file(project, "a.py", "sha-aaa")
    assert hit is not None and hit["symbol_record"] == record
    assert hit["findings"] == findings
    assert cache.lookup_file(project, "a.py", "sha-bbb") is None
    assert cache.lookup_file(project, "other.py", "sha-aaa") is None
    assert cache.file_hits == 1 and cache.file_misses == 2


# Run the case in a disposable directory to isolate filesystem state.
def test_file_cache_invalidated_by_config_change(tmp_path, monkeypatch):
    """Changing the banned-function config invalidates every per-file
    entry (the config fingerprint is part of the key)."""
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    cache.store_file("p", "a.py", "sha-aaa", 10, "python",
                     {"file": "a.py"}, [])
    assert cache.lookup_file("p", "a.py", "sha-aaa") is not None
    monkeypatch.setattr(cache_mod, "BANNED_FUNCTIONS",
                        {"connect_db_v1": "connect_db_v2", "new_banned": "x"})
    cache2 = _open_cache(db)
    assert cache2.lookup_file("p", "a.py", "sha-aaa") is None, (
        "config change must invalidate cached per-file entries")


# Run the case in a disposable directory to isolate filesystem state.
def test_file_cache_invalidated_by_code_change(tmp_path, monkeypatch):
    """Changing the rule code invalidates entries (the versions
    fingerprint hashes the analyzer sources)."""
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    cache.store_file("p", "a.py", "sha-aaa", 10, "python",
                     {"file": "a.py"}, [])
    assert cache.lookup_file("p", "a.py", "sha-aaa") is not None
    monkeypatch.setattr(cache_mod, "compute_versions_fingerprint",
                        lambda: "different-versions-fingerprint")
    cache2 = _open_cache(db)
    assert cache2.lookup_file("p", "a.py", "sha-aaa") is None


# Run the case in a disposable directory to isolate filesystem state.
def test_file_cache_eviction_lru(tmp_path, monkeypatch):
    """The per-project file cache stays under its cap (oldest first)."""
    monkeypatch.setattr(cache_mod, "FILE_CACHE_MAX_ENTRIES", 3)
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    for i in range(5):
        cache.store_file("p", f"f{i}.py", f"sha-{i}", 10, "python",
                         {"file": f"f{i}.py"}, [])
        time.sleep(0.01)  # distinct last_used ordering
    count = cache.conn.execute(
        "SELECT COUNT(*) FROM file_cache WHERE project_id = 'p'"
    ).fetchone()[0]
    assert count == 3, f"cache grew past its cap: {count} entries"


# Run the case in a disposable directory to isolate filesystem state.
def test_project_identity_stable_and_distinct(tmp_path):
    """Same local dir -> same id; different dirs -> different ids;
    a ZIP keeps its id across a re-zip of identical content."""
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    _write(a, "x.py", "x = 1\n")
    _write(b, "x.py", "x = 1\n")
    id_a = cache_mod.project_id_for_source(str(a), "local")
    assert id_a == cache_mod.project_id_for_source(str(a), "local")
    assert id_a != cache_mod.project_id_for_source(str(b), "local")
    assert id_a != cache_mod.project_id_for_source(
        "https://github.com/example/repo", "github")
    z1 = tmp_path / "one.zip"
    z2 = tmp_path / "two.zip"
    for z in (z1, z2):
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("x.py", "x = 1\n")
    assert (cache_mod.project_id_for_source(str(z1), "zip")
            == cache_mod.project_id_for_source(str(z2), "zip"))


# Run the case in a disposable directory to isolate filesystem state.
def test_batched_store_flushes_all(tmp_path):
    """Bulk store with commit=False + flush() persists every entry.

    Regression: a commit per file cost 178 s for 3,033 files on
    synth-big (the cache_store stage was slower than the scan it
    was speeding up). Bulk callers batch; flush() is the commit.
    """
    cache = _open_cache(tmp_path / "c.db")
    for i in range(200):
        cache.store_file("p1", f"f{i}.py", f"h{i}", 10, "python",
                         {"imports": []}, [], commit=False)
    cache.flush()
    cache2 = _open_cache(tmp_path / "c.db")
    assert cache2.lookup_file("p1", "f0.py", "h0") is not None
    assert cache2.lookup_file("p1", "f199.py", "h199") is not None
    assert cache2.lookup_file("p1", "f100.py", "wrong") is None


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_cache_ttl_and_expiry(tmp_path):
    """A fresh registry entry is reused; an expired one is deleted
    on read and never served (stale security data is not trusted)."""
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    payload = {"latest": "2.0", "yanked": False, "last_release": None}
    cache.registry_store("pypi", "requests", "1.0", payload)
    assert cache.registry_lookup("pypi", "requests", "1.0") == payload
    assert cache.registry_lookup("pypi", "requests", "2.0") is None
    cache.registry_store("pypi", "old", "1.0", payload, ttl_seconds=0)
    assert cache.registry_lookup("pypi", "old", "1.0") is None
    rows = cache.conn.execute(
        "SELECT COUNT(*) FROM registry_cache WHERE package = 'old'"
    ).fetchone()[0]
    assert rows == 0, "expired entry was not deleted on read"


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_purge_on_manifest_removal(tmp_path):
    """Removing a dependency from every manifest purges its cached
    registry answer."""
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    cache.registry_store("pypi", "moment", "2.0", {"latest": "2.0"})
    cache.registry_store("pypi", "nose", "1.0", {"latest": "1.0"})
    removed = cache.registry_purge_packages("pypi", {"moment"})
    assert removed == 1
    assert cache.registry_lookup("pypi", "moment", "2.0") is None
    assert cache.registry_lookup("pypi", "nose", "1.0") is not None


# Run the case in a disposable directory to isolate filesystem state.
def test_file_record_matches_brute_force(tmp_path):
    """file_record reads the per-file indexes, not the whole table.

    Regression: the old implementation scanned every function /
    config / SQL / API use once per file (O(n^2) — 143.6 s of the
    huge cold scan's cache_store stage). The indexed record must be
    byte-identical to a brute-force recomputation, and a purge +
    reload roundtrip must not change it.
    """
    from conftest import SAMPLES_DIR

    root = SAMPLES_DIR / "sample-python"
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    for rel in table.files:
        got = table.file_record(rel)
        brute_functions = [
            symbol_table._dataclass_dict(d)
            for defs in table.functions.values()
            for d in defs if d.file == rel
        ]
        assert got["functions"] == brute_functions
        assert got["config_uses"] == [
            symbol_table._dataclass_dict(u) for u in table.config_uses
            if u.file == rel
        ]
        assert got["sql_uses"] == [
            symbol_table._dataclass_dict(u) for u in table.sql_uses
            if u.file == rel
        ]
        assert got["api_uses"] == [
            symbol_table._dataclass_dict(u) for u in table.api_uses
            if u.file == rel
        ]
        assert got["package_imports"] == {
            pkg: sorted(ln for f, ln in pairs if f == rel)
            for pkg, pairs in table.package_imports.items()
            if any(f == rel for f, _ln in pairs)
        }
    # Purge + reload roundtrip keeps every record identical.
    records = {f: table.file_record(f) for f in table.files}
    rel = table.files[0]
    table.purge_file(rel)
    table.load_file_record(records[rel])
    assert table.file_record(rel) == records[rel]


# Run the case in a disposable directory to isolate filesystem state.
def test_symbol_records_lossless_roundtrip(tmp_path):
    """A table rebuilt from per-file records keeps package imports,
    config keys, DB tables and the has_* flags (R7/R8/R9 need them)."""
    from conftest import SAMPLES_DIR

    root = SAMPLES_DIR / "sample-python"
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    records = [table.file_record(f) for f in table.files]
    blob = json.dumps(records)
    rebuilt = symbol_table.SymbolTable(files=[], all_files=[])
    for record in json.loads(blob):
        rebuilt.load_file_record(record, rebuild=False)
    rebuilt.rebuild_derived()
    assert rebuilt.package_imports == table.package_imports
    assert rebuilt.config_keys == table.config_keys
    assert rebuilt.db_tables == table.db_tables
    assert rebuilt.has_config == table.has_config
    assert rebuilt.has_schema == table.has_schema
    assert rebuilt.functions.keys() == table.functions.keys()
    before = rules.run_all(root, files, table)
    after = rules.run_all(root, rebuilt.files, rebuilt)
    assert sorted((f.rule_id, f.file, f.line, f.message)
                  for f in before) == sorted(
        (f.rule_id, f.file, f.line, f.message) for f in after)


# ---------------------------------------------------------------------------
# Phase 4 + 11 — scan-level behaviour (tools mocked out: the cache's
# domain is the own rules + F1; the real-tools parity is proven by
# the synth benchmarks, not by unit tests).
# ---------------------------------------------------------------------------


# Called by pytest fixture injection. Inputs: monkeypatch. Returns None. Changes test state.
@pytest.fixture
def no_tools(monkeypatch):
    monkeypatch.setattr(scanner.tools, "run_all", lambda *a, **k: {})


# Called by test_cache_never_stores_r3_messages, test_two_projects_never_share_cache. Inputs:
# tmp_path. Returns tmp_path.
def _fixture(tmp_path):
    """A small project with cross-file findings (R1/R3/R5) and a
    per-file finding (B6), so parity covers both halves.

    R3 fires through a shared importer: ``other.py`` imports
    ``helper`` from both ``defs.py`` and ``dup.py`` (neither of
    which imports it from the other, so the wrapper exemption does
    not apply). ``caller.py`` / ``main.py`` call the ``defs.py``
    helper without defining it, so an arity change in ``defs.py``
    revalidates them.
    """
    _write(tmp_path, "defs.py", "def helper(x):\n    return x\n")
    _write(tmp_path, "dup.py", "def helper(x):\n    return x * 2\n")
    _write(tmp_path, "main.py",
           "from defs import helper\n\n\n"
           "def main():\n    return helper(1) + ghost()\n\n\n"
           "main()\n")
    _write(tmp_path, "other.py",
           "from defs import helper\nfrom dup import helper\n\n\n"
           "def calc():\n    return 1 / 0\n\n\n"
           "print(helper(2))\n")
    _write(tmp_path, "caller.py",
           "from defs import helper\n\n\nprint(helper(1))\n")
    _write(tmp_path, "dead.py", "def never_called():\n    return 9\n")
    return tmp_path


# Run the case in a disposable directory to isolate filesystem state.
def test_warm_scan_reuses_and_reports_hit_rate(tmp_path, no_tools):
    """Second scan of an unchanged project: warm reuse, identical
    findings, real profiler cache counts, all files reused."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    cold = scanner.scan(str(root), db_path=db)
    assert cold["cache"]["warm_reuse"] is False
    assert cold["cache"]["reused"] == 0
    assert cold["cache"]["analyzed"] == len(cold["file_states"])
    warm = scanner.scan(str(root), db_path=db)
    assert warm["cache"]["warm_reuse"] is True
    assert warm["cache"]["warm_reuse_scan_id"] == cold["scan_id"]
    assert _finding_keys(warm["findings"]) == _finding_keys(cold["findings"])
    assert all(s == "reused_from_cache" for s in warm["file_states"].values())
    assert warm["performance"]["cache"]["hits"] == len(warm["file_states"])
    assert warm["performance"]["cache"]["misses"] == 0
    # The warm scan added no duplicate finding rows.
    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute(
            "SELECT COUNT(*) FROM findings").fetchone()[0]
    finally:
        conn.close()
    assert rows == len(cold["findings"])
    # Restart persistence: a fresh scan (new connection, same DB file)
    # still hits — the cache is SQLite, not memory.
    warm2 = scanner.scan(str(root), db_path=db)
    assert warm2["cache"]["warm_reuse"] is True


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_parity_one_file_change(tmp_path, no_tools):
    """1-file change: incremental rescan findings == clean full scan
    of the changed project (ground truth), with the changed file
    freshly analyzed and the rest partially revalidated."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    first = scanner.scan(str(root), db_path=db)
    assert first["findings"]
    # Change one file: define the ghost (resolves R1) and call it
    # with the wrong arity (same-file B3) — cross-file findings must
    # move too.
    _write(root, "main.py",
           "from defs import helper\n\n\n"
           "def ghost(a, b):\n    return a + b\n\n\n"
           "def main():\n    return helper(1) + ghost(1)\n\n\n"
           "main()\n")
    inc = scanner.rescan(db, first["scan_id"], root)
    assert inc["cache"]["warm_reuse"] is False
    assert inc["file_states"]["main.py"] == "freshly_analyzed"
    assert inc["file_states"]["defs.py"] == "partially_revalidated"
    assert inc["cache"]["analyzed"] == 1
    assert inc["cache"]["reused"] == 5
    # Ground truth: a full scan of the changed project, fresh DB.
    truth_db = tmp_path / "truth.db"
    truth = scanner.scan(str(root), db_path=truth_db, use_cache=False)
    assert _finding_keys(inc["findings"]) == _finding_keys(truth["findings"]), (
        "incremental findings differ from the clean full scan")
    # The rescan diff agrees: R1 ghost resolved, R2 ghost(1) new.
    assert inc["resolved"] >= 1
    assert any(f["rule_id"] == "R1" and "ghost" in f["message"]
               for f in inc["comparison"]["resolved_findings"])


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_parity_deleted_and_renamed(tmp_path, no_tools):
    """Deleted and renamed files: incremental == full scan, cache
    entries for the old path are purged, the new path is analyzed."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    first = scanner.scan(str(root), db_path=db)
    (root / "dead.py").unlink()
    (root / "other.py").rename(root / "renamed.py")
    inc = scanner.rescan(db, first["scan_id"], root)
    # A rename is a delete (old path) + a new file: dead.py and the
    # old other.py path both lose their cache entries.
    assert inc["cache"]["deleted"] == 2
    assert inc["file_states"]["renamed.py"] == "freshly_analyzed"
    assert "renamed.py" in inc["file_states"]
    assert "dead.py" not in inc["file_states"]
    assert not [f for f in inc["findings"] if f.file == "dead.py"]
    truth_db = tmp_path / "truth.db"
    truth = scanner.scan(str(root), db_path=truth_db, use_cache=False)
    assert _finding_keys(inc["findings"]) == _finding_keys(truth["findings"])


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_parity_caller_revalidation(tmp_path, no_tools):
    """Changing a definition revalidates its callers across files:
    the affected set names them, and parity still holds."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    first = scanner.scan(str(root), db_path=db)
    _write(root, "defs.py",
           "def helper(x, y):\n    return x + y\n")
    inc = scanner.rescan(db, first["scan_id"], root)
    assert "main.py" in inc["cache"]["affected_files"] or \
        "other.py" in inc["cache"]["affected_files"], (
            f"callers of the changed helper not reported affected: "
            f"{inc['cache']['affected_files']}")
    truth = scanner.scan(str(root), db_path=tmp_path / "truth.db",
                         use_cache=False)
    assert _finding_keys(inc["findings"]) == _finding_keys(truth["findings"])


# Run the case in a disposable directory to isolate filesystem state.
def test_rescan_full_flag_reanalyses_everything(tmp_path, no_tools):
    """rescan --full (use_cache=False) re-analyses every file but
    still matches the incremental result."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    first = scanner.scan(str(root), db_path=db)
    _write(root, "dead.py", "def now_used():\n    return 1\n")
    full = scanner.rescan(db, first["scan_id"], root, use_cache=False)
    assert full["cache"]["analyzed"] == len(full["file_states"])
    assert full["cache"]["reused"] == 0
    truth = scanner.scan(str(root), db_path=tmp_path / "truth.db",
                         use_cache=False)
    assert _finding_keys(full["findings"]) == _finding_keys(truth["findings"])


# Run the case in a disposable directory to isolate filesystem state.
def test_cache_never_stores_r3_messages(tmp_path, no_tools):
    """Cross-file findings (R3's long messages) are never persisted
    in the per-file cache — only compact records + per-file findings."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    result = scanner.scan(str(root), db_path=db)
    assert [f for f in result["findings"] if f.rule_id == "R3"], (
        "fixture produced no R3 findings to check against")
    conn = sqlite3.connect(str(db))
    try:
        payloads = [row[0] for row in conn.execute(
            "SELECT payload FROM file_cache").fetchall()]
    finally:
        conn.close()
    assert payloads, "no per-file cache entries were stored"
    blob = "\n".join(payloads)
    assert "is defined in more than one file" not in blob
    assert "connected by an import" not in blob


# Run the case in a disposable directory to isolate filesystem state.
def test_config_change_invalidates_scan_cache(tmp_path, no_tools, monkeypatch):
    """Changing the banned-function list re-analyses every file and
    the R6 findings follow the new config (never stale)."""
    root = _fixture(tmp_path)
    _write(root, "old.py",
           "def connect_db_v1():\n    return 1\n\n\n"
           "connect_db_v1()\n")
    db = tmp_path / "scan.db"
    first = scanner.scan(str(root), db_path=db)
    assert [f for f in first["findings"] if f.rule_id == "R6"]
    monkeypatch.setattr(cache_mod, "BANNED_FUNCTIONS", {})
    monkeypatch.setattr(rules, "BANNED_FUNCTIONS", {})
    second = scanner.scan(str(root), db_path=db)
    assert second["cache"]["warm_reuse"] is False
    assert second["cache"]["analyzed"] == len(second["file_states"])
    assert not [f for f in second["findings"] if f.rule_id == "R6"]


# Run the case in a disposable directory to isolate filesystem state.
def test_two_projects_never_share_cache(tmp_path, no_tools):
    """Different projects get different identities; scanning project
    B never reuses project A's warm scan."""
    a = _fixture(tmp_path / "a")
    b = _fixture(tmp_path / "b")
    _write(b, "extra.py", "def extra():\n    return 1\n")
    db = tmp_path / "scan.db"
    scanner.scan(str(a), db_path=db)
    result_b = scanner.scan(str(b), db_path=db)
    assert result_b["cache"]["warm_reuse"] is False
    assert result_b["cache"]["analyzed"] == len(result_b["file_states"])


# ---------------------------------------------------------------------------
# Phase 8 — registry cache behaviour
# ---------------------------------------------------------------------------


# Limit the replacement dependencies to this case.
def test_http_get_json_tunnels_through_proxy(monkeypatch):
    """_http_get_json honours the egress proxy: the connection is
    opened TO the proxy and set_tunnel names the registry host.

    (Regression: the first pooled implementation had this backwards
    — HTTPSConnection(target) + set_tunnel(proxy) — which connected
    straight to the registry and failed in this sandbox, so every
    registry lookup silently failed open.)"""
    import http.client

    created: list = []
    tunneled: list = []

    # Used by getresponse.
    class _FakeResp:
        status = 200

        # Called by local test harness. Returns b'{"latest": "9.9"}'.
        def read(self):
            return b'{"latest": "9.9"}'

    # Used by local test harness.
    class _FakeConn:
        # Inputs: host, port, timeout. Returns None.
        def __init__(self, host, port=None, timeout=None):
            created.append((host, port))

        # Called by local test harness. Inputs: host, port, headers. Returns None.
        def set_tunnel(self, host, port=None, headers=None):
            tunneled.append((host, port, headers))

        # Called by local test harness. Inputs: args, kwargs. Returns None.
        def request(self, *args, **kwargs):
            pass

        # Called by local test harness. Returns _FakeResp result.
        def getresponse(self):
            return _FakeResp()

        # Called by test_cache_never_stores_r3_messages, test_cache_stats_and_schema_migration.
        # Returns None.
        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", _FakeConn)
    monkeypatch.setenv(
        "https_proxy", "http://user:secret@proxy.example:3128")
    monkeypatch.delenv("http_proxy", raising=False)
    result = future._http_get_json("https://pypi.org/pypi/six/json")
    assert result == {"latest": "9.9"}
    assert created == [("proxy.example", 3128)], (
        f"connection must open to the proxy, not the registry: {created}")
    assert tunneled and tunneled[0][0] == "pypi.org" \
        and tunneled[0][1] == 443, f"set_tunnel must name the target: {tunneled}"
    assert tunneled[0][2]["Proxy-Authorization"].startswith("Basic "), (
        "proxy credentials must be sent on the CONNECT")


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_ttl_cache_avoids_repeat_lookups(tmp_path, monkeypatch):
    """The second dependency check reuses the persistent registry
    cache: no second network call for the same package."""
    _write(tmp_path, "requirements.txt", "moment==2.0\nnose==1.0\n")
    _write(tmp_path, "app.py", "import moment\nimport nose\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    calls: list[str] = []

    # Called by local test harness. Inputs: name. Returns mapping.
    def _lookup(name):
        calls.append(name)
        return {"latest": "2.0", "yanked": False, "last_release": None}

    monkeypatch.setattr(future, "pypi_info", _lookup)
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    future.check_dependencies(tmp_path, files, cache=cache,
                              project_id="proj-deps")
    first_calls = list(calls)
    assert sorted(first_calls) == ["moment", "nose"]
    future.check_dependencies(tmp_path, files, cache=cache,
                              project_id="proj-deps")
    assert calls == first_calls, (
        f"registry looked up again despite a fresh cache: {calls}")
    assert cache.registry_hits == 2
    stats = cache.stats()
    assert stats["registry_hit_rate"] == 0.5


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_dedup_across_manifests(tmp_path, monkeypatch):
    """The same package in two manifests is looked up once per stage."""
    _write(tmp_path, "requirements.txt", "moment==2.0\n")
    _write(tmp_path, "pyproject.toml",
           '[project]\ndependencies = ["moment==2.0"]\n')
    _write(tmp_path, "app.py", "import moment\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    calls: list[str] = []

    # Called by local test harness. Inputs: name. Returns mapping.
    def _lookup(name):
        calls.append(name)
        return {"latest": "2.0", "yanked": False, "last_release": None}

    monkeypatch.setattr(future, "pypi_info", _lookup)
    deps = future.parse_manifests(tmp_path)
    assert len(deps) == 2, f"expected moment twice, got {deps}"
    future.lookup_registries_parallel(deps)
    assert calls == ["moment"], f"duplicate lookup not deduped: {calls}"


# Run the case in a disposable directory to isolate filesystem state.
def test_manifest_change_purges_removed_dep_registry(tmp_path, monkeypatch):
    """Editing a manifest to drop a dependency purges its cached
    registry answer; the kept dependency's entry survives."""
    _write(tmp_path, "requirements.txt", "moment==2.0\nnose==1.0\n")
    _write(tmp_path, "app.py", "import moment\nimport nose\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    monkeypatch.setattr(
        future, "pypi_info",
        lambda name: {"latest": "2.0", "yanked": False,
                      "last_release": None})
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    future.check_dependencies(tmp_path, files, cache=cache,
                              project_id="proj-deps")
    assert cache.registry_lookup("pypi", "moment", "2.0") is not None
    _write(tmp_path, "requirements.txt", "nose==1.0\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    future.check_dependencies(tmp_path, files, cache=cache,
                              project_id="proj-deps")
    assert cache.registry_lookup("pypi", "moment", "2.0") is None, (
        "removed dependency's registry entry survived the manifest edit")
    assert cache.registry_lookup("pypi", "nose", "1.0") is not None


# Run the case in a disposable directory to isolate filesystem state.
def test_offline_registry_still_degrades_with_cache(tmp_path, monkeypatch):
    """An offline registry with a cache present: no crash, findings
    still returned, incomplete checks reported (never blocking)."""
    _write(tmp_path, "requirements.txt", "moment==2.0\n")
    _write(tmp_path, "app.py", "import moment\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    monkeypatch.setattr(future, "pypi_info", lambda name: None)
    db = tmp_path / "c.db"
    cache = _open_cache(db)
    warnings: list[str] = []
    findings = future.check_dependencies(
        tmp_path, files, warnings=warnings, cache=cache,
        project_id="proj-offline")
    assert [f for f in findings if f.rule_id == "F1"], "F1 lost when offline"
    assert warnings and "incomplete" in warnings[0].lower()
    # A failed lookup is never cached (an offline registry must not
    # poison later scans).
    assert cache.registry_lookup("pypi", "moment", "2.0") is None


# Run the case in a disposable directory to isolate filesystem state.
def test_cache_stats_and_schema_migration(tmp_path):
    """Old databases gain the cache tables without losing scans;
    stats report real counts."""
    db = tmp_path / "old.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY, source TEXT,"
        " source_type TEXT, started_at TEXT, finished_at TEXT,"
        " status TEXT, files_scanned INTEGER, files_total INTEGER,"
        " total_findings INTEGER)")
    conn.execute(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY, scan_id INTEGER,"
        " tool TEXT, rule_id TEXT, category TEXT, severity TEXT,"
        " file TEXT, line INTEGER, col INTEGER, message TEXT,"
        " fix TEXT, safe_fix INTEGER, status TEXT)")
    conn.execute(
        "INSERT INTO scans (id, source, source_type, started_at, status)"
        " VALUES (1, 'old', 'local', '2026-01-01', 'done')")
    conn.commit()
    conn.close()
    # init_db migrates: the old scan survives, cache tables exist.
    conn = store.init_db(db)
    try:
        assert store.get_scan(conn, 1)["source"] == "old"
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"file_cache", "project_cache", "registry_cache",
                "cache_meta"} <= tables
        version = conn.execute(
            "SELECT value FROM cache_meta WHERE key = "
            "'cache_schema_version'").fetchone()[0]
        assert version == "1"
    finally:
        conn.close()
    cache = _open_cache(db)
    assert cache.stats()["file_entries"] == 0
