# Visits Python ASTs and JS/TS trees to index bindings, calls, imports and data references. Rules
# and the semantic view consume the index.
"""CodeScope semantic stage — the whole-project symbol table.

First pass over ALL files, then the rules run against the finished table
(whole-project, not per-file). The table collects every function,
variable, import, config key and database table in the project, plus the
call sites, config-key uses, SQL strings and old-API URLs the rules need.

JavaScript / TypeScript: function definitions and calls are extracted
with Tree-sitter when it is available. When Tree-sitter is NOT
installed, a simple regex scan is used instead (``function name(`` for
definitions, ``name(`` for calls) and the fallback is recorded in
``SymbolTable.js_fallback_files`` — the scan never crashes either way.

The scanned code is only read and parsed, never executed.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import parser as parser_mod

# ---------------------------------------------------------------------------
# Data records (see DESIGN.md for the contract)
# ---------------------------------------------------------------------------


# Used by walk, _add_js_function.
@dataclass
class FunctionDef:
    """One function definition found in the project."""

    name: str
    file: str  # path relative to the project root, POSIX style
    line: int
    params: list[str]  # parameter names, in order (no *args/**kwargs marker)
    calls: list[str] = field(default_factory=list)  # names called inside it
    # Extra arity info (defaulted, so FunctionDef(name, file, line, params,
    # calls) construction from DESIGN.md still works):
    has_varargs: bool = False  # True if the def takes *args or **kwargs
    min_args: int = 0  # number of required positional parameters
    # Positional arity, separate from the bound names in ``params``:
    # a destructured parameter (``function f({a, b})``) binds TWO names
    # but takes ONE positional argument, so counting the names as the
    # maximum let a two-argument call slip through R2/B3 (a false
    # negative only). ``positional_count`` counts each parameter once
    # (a pattern counts as one); ``kwonly_count`` counts Python
    # keyword-only parameters, which are passable as keywords but not
    # positionally. None means "not recorded" — the rules then fall
    # back to len(params), the old behaviour.
    positional_count: int | None = None
    kwonly_count: int = 0
    # Extra shape info for the cross-file rules (all defaulted):
    is_method: bool = False  # True if defined inside a class body
    # True if defined inside another function. A nested function is an
    # implementation detail of its enclosing function: it can never
    # collide across files (R3) and is not project-level dead code (R5).
    is_nested: bool = False
    decorated: bool = False  # True if the def has any decorator
    # True for an @overload signature (or a TS overload signature with
    # no body): one implementation with several signatures is not a
    # duplicate definition (B2/R3 must not count the signatures).
    is_overload: bool = False


# Fields: module, file, line, is_local, guarded, names, source_names, level, is_reexport.
# Used by visit_Import, load_file_record.
@dataclass
class Import:
    """One import statement."""

    module: str  # dotted module name as written ("" for a bare relative import)
    file: str  # file that contains the import, relative POSIX path
    line: int
    is_local: bool = False  # True if it imports another file of this project
    # Extra shape info (defaulted):
    guarded: bool = False  # True if inside try/if/function (optional import)
    names: list[str] = field(default_factory=list)  # binding names it brings in
    # Original names before any ``as`` alias (``from x import f as g``
    # imports ``f``). Empty for a plain ``import x`` (that brings in a
    # module, not a function name) and for JS namespace imports.
    source_names: list[str] = field(default_factory=list)
    # Relative-import level (``from ..x import y`` has level 2); 0 for
    # absolute imports and JS imports.
    level: int = 0
    # True for a JS/TS re-export (``export {x} from './m'``,
    # ``export * from './m'``): the module is a real dependency (the
    # import graph / reverse index must see it, so re-exports
    # resolve), but it binds NO name in this file's namespace, so it
    # can never shadow a local definition (R3) the way an import can.
    is_reexport: bool = False


# Fields: name, file, line, col, arg_count, is_attribute, locally_bound.
# Used by walk, _record_call.
@dataclass
class CallSite:
    """One place a function is called."""

    name: str  # bare name, or attribute name for obj.name(...) calls
    file: str
    line: int
    col: int = 0
    arg_count: int | None = None  # None when the count is ambiguous (*args)
    is_attribute: bool = False  # True for obj.name(...) calls
    # True when the callee name is bound in the enclosing function at
    # the call site (a parameter, a walrus/assignment target, a local
    # variable): the call resolves to that local binding, NOT to any
    # top-level definition of the same name elsewhere in the project.
    # This is what stops R2 flagging pytest fixtures (``httpbin``),
    # callbacks passed as parameters (``func``) and walrus-bound
    # file methods (``tell``).
    locally_bound: bool = False


# Fields: key, file, line.
# Used by visit_Subscript, visit_Attribute.
@dataclass
class ConfigUse:
    """One config["KEY"] / config.KEY use in code."""

    key: str
    file: str
    line: int


# Fields: table, file, line, statement.
# Used by load_file_record, _scan_string_for_sql_and_api.
@dataclass
class SqlUse:
    """One SQL string in code that names a table."""

    table: str
    file: str
    line: int
    statement: str = ""  # SELECT / INSERT / UPDATE / DELETE


# Fields: url, file, line.
# Used by load_file_record, _scan_string_for_sql_and_api.
@dataclass
class ApiUse:
    """One string literal that looks like an old-API (v1) URL."""

    url: str
    file: str
    line: int


# Used by build.
@dataclass
class SymbolTable:
    """The whole-project symbol table (see DESIGN.md)."""

    functions: dict[str, list[FunctionDef]] = field(default_factory=dict)
    variables: dict[str, set[str]] = field(default_factory=dict)
    imports: dict[str, list[Import]] = field(default_factory=dict)
    config_keys: set[str] = field(default_factory=set)
    db_tables: set[str] = field(default_factory=set)
    package_imports: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    # Extras the rule engine needs (all derived in the same first pass):
    calls: dict[str, list[CallSite]] = field(default_factory=dict)
    config_uses: list[ConfigUse] = field(default_factory=list)
    sql_uses: list[SqlUse] = field(default_factory=list)
    api_uses: list[ApiUse] = field(default_factory=list)
    exported_functions: set[str] = field(default_factory=set)
    has_config: bool = False  # True when a config.json exists in the project
    has_schema: bool = False  # Schema file or a literal table declaration.
    files: list[str] = field(default_factory=list)  # relative POSIX paths
    # Every source/manifest file in the working copy, vendored files
    # included — used ONLY for B4's "does this module exist" check.
    # No rule runs on a vendored file; the table's functions, imports
    # and variables still come from ``files`` alone. Defaults to
    # ``files`` when the caller does not pass it (tests, old callers).
    all_files: list[str] = field(default_factory=list)
    js_fallback_files: list[str] = field(default_factory=list)
    dunder_all: set[str] = field(default_factory=set)  # names in __all__
    # Names loaded (read) anywhere in the project: bare ``name`` loads
    # and attribute loads (``obj.name``). A function passed as a
    # callback, stored in a dict, or assigned to a variable is USED
    # even though it is never called directly — R5 must not call it
    # dead. (Calls are a subset of loads; the two sets are kept
    # separate so R5 can use both.)
    name_uses: set[str] = field(default_factory=set)
    # Original names imported anywhere, before any ``as`` alias:
    # ``from ._types import is_prepared as _is_prepared`` imports
    # ``is_prepared`` even though the binding in the importing file is
    # ``_is_prepared`` — R5 must not call it dead.
    imported_original_names: set[str] = field(default_factory=set)
    # --- Per-file attribution of the global sets above (Phase 6) ---
    # The cache phase persists per-file records and rebuilds the
    # table from them, so every global set needs a per-file source:
    # ``name_uses_by_file[file]`` (loads in that file),
    # ``exported_by_file[file]`` (JS exports / ``__all__`` entries
    # are kept separately as ``dunder_all_by_file[file]``). The
    # global sets are always the union of the per-file maps —
    # see ``rebuild_derived``.
    name_uses_by_file: dict[str, set[str]] = field(default_factory=dict)
    exported_by_file: dict[str, set[str]] = field(default_factory=dict)
    dunder_all_by_file: dict[str, set[str]] = field(default_factory=dict)
    # --- Per-file attribution added by the cache phase (Phase 4) ---
    # Without these, a table rebuilt from per-file records lost data
    # the rules need: ``package_imports`` (R9 reads it), the config
    # keys of a config.json and the tables of a *.sql file (R7/R8
    # read ``config_keys`` / ``db_tables`` / ``has_config`` /
    # ``has_schema``). The maps below make ``file_record`` lossless:
    # ``config_keys_by_file[file]``, ``db_tables_by_file[file]`` and
    # ``package_imports_by_file[file]`` ({package: [lines]}).
    # ``js_fallback_files`` is per-file too (recorded on the record
    # as a boolean). All are rebuilt by ``rebuild_derived``.
    config_keys_by_file: dict[str, set[str]] = field(default_factory=dict)
    db_tables_by_file: dict[str, set[str]] = field(default_factory=dict)
    package_imports_by_file: dict[str, dict[str, list[int]]] = field(
        default_factory=dict)
    # --- Per-file indexes of the flat lists (Phase 4, perf) ---
    # ``file_record`` used to scan the whole table once per file
    # (every function's defs, every config / SQL / API use) — O(n^2)
    # across a scan, 143.6 s of the huge cold scan's cache_store
    # stage. These maps are rebuilt by ``rebuild_derived`` from the
    # flat lists (the flats stay canonical; the maps are the index),
    # so ``file_record`` and ``purge_file`` are O(file) instead.
    functions_by_file: dict[str, list["FunctionDef"]] = field(
        default_factory=dict)
    config_uses_by_file: dict[str, list["ConfigUse"]] = field(
        default_factory=dict)
    sql_uses_by_file: dict[str, list["SqlUse"]] = field(
        default_factory=dict)
    api_uses_by_file: dict[str, list["ApiUse"]] = field(
        default_factory=dict)
    # --- Reverse-dependency indexes (Phase 6) ---
    # ``reverse_imports[target]`` = files importing target (resolved
    # file paths, not module strings), so a changed definition
    # revalidates exactly its importers; ``name_callers[name]`` =
    # files with a call site for that name, so a changed function
    # revalidates its callers. Rebuilt by ``rebuild_derived``.
    reverse_imports: dict[str, set[str]] = field(default_factory=dict)
    name_callers: dict[str, set[str]] = field(default_factory=dict)
    # --- Declared Python dependencies (B4 manifest awareness) ---
    # Normalised (PEP 503) package names declared by ANY dependency
    # manifest in the project: pyproject.toml (project, optional and
    # dependency-group deps, at any depth — examples/*/pyproject.toml
    # included), requirements*.txt, Pipfile / setup.cfg, and the
    # resolved package lists of uv.lock / poetry.lock / Pipfile.lock
    # (which also cover transitive deps). An import of a declared
    # package is installed by the project's own setup, so B4 must
    # not call it a missing module. Per-file attribution keeps the
    # cache records lossless, like config_keys_by_file above.
    declared_dependencies: set[str] = field(default_factory=set)
    declared_dependencies_by_file: dict[str, set[str]] = field(
        default_factory=dict)

    # -- per-file records (Phase 6, compact + serialisable) --------
    def file_record(self, rel: str) -> dict:
        """Compact, JSON-serialisable record of one file's symbols.

        The shape the later cache phase persists per file (see
        DESIGN.md "Per-file symbol records"): definitions, imports,
        references (calls + name loads), variables, ``__all__`` /
        exports, and the config / SQL / API uses. Everything is
        plain dicts / lists / strings / numbers — no ASTs, no sets,
        no objects — so it round-trips through ``json`` unchanged.
        The global sets (``name_uses``, ``dunder_all``,
        ``exported_functions``, ``imported_original_names``) are NOT
        stored per record; they are rebuilt from the records by
        :meth:`rebuild_derived`. Reads only the per-file indexes
        (rebuilt by :meth:`rebuild_derived`), so one record costs
        O(file), never O(table) — see the ``*_by_file`` fields above.
        """
        functions = [
            _dataclass_dict(d)
            for d in self.functions_by_file.get(rel, [])
        ]
        return {
            "file": rel,
            "functions": functions,
            "imports": [
                _dataclass_dict(imp)
                for imp in self.imports.get(rel, [])
            ],
            "calls": [
                _dataclass_dict(site)
                for site in self.calls.get(rel, [])
            ],
            "variables": sorted(self.variables.get(rel, set())),
            "name_uses": sorted(self.name_uses_by_file.get(rel, set())),
            "exported": sorted(self.exported_by_file.get(rel, set())),
            "dunder_all": sorted(self.dunder_all_by_file.get(rel, set())),
            "config_uses": [
                _dataclass_dict(u)
                for u in self.config_uses_by_file.get(rel, [])
            ],
            "sql_uses": [
                _dataclass_dict(u)
                for u in self.sql_uses_by_file.get(rel, [])
            ],
            "api_uses": [
                _dataclass_dict(u)
                for u in self.api_uses_by_file.get(rel, [])
            ],
            # Lossless extras (Phase 4): without these a table rebuilt
            # from records lost R9's package imports and R7/R8's
            # config keys / DB tables. Package imports come straight
            # from the per-file map (this file's lines only).
            "package_imports": {
                pkg: sorted(lines)
                for pkg, lines
                in self.package_imports_by_file.get(rel, {}).items()
            },
            "config_keys": sorted(self.config_keys_by_file.get(rel, set())),
            "db_tables": sorted(self.db_tables_by_file.get(rel, set())),
            "declared_dependencies": sorted(
                self.declared_dependencies_by_file.get(rel, set())),
            "js_fallback": rel in self.js_fallback_files,
        }

    # Inputs: record, rebuild. Returns None. Updates instance state.
    def load_file_record(self, record: dict, rebuild: bool = True) -> None:
        """Merge one :meth:`file_record` back into the table.

        Replaces any previous entries for that file (a re-scan of a
        changed file), then restores its definitions / imports /
        references. With ``rebuild=True`` (default) the derived
        sets and reverse indexes are rebuilt at once; a bulk loader
        should pass ``rebuild=False`` per record and call
        :meth:`rebuild_derived` once at the end.
        """
        rel = record["file"]
        self.purge_file(rel, rebuild=False)
        for raw in record.get("functions", []):
            funcdef = FunctionDef(**raw)
            self.functions.setdefault(funcdef.name, []).append(funcdef)
        for raw in record.get("imports", []):
            self.imports.setdefault(rel, []).append(Import(**raw))
        for raw in record.get("calls", []):
            self.calls.setdefault(rel, []).append(CallSite(**raw))
        if record.get("variables"):
            self.variables[rel] = set(record["variables"])
        if record.get("name_uses"):
            self.name_uses_by_file[rel] = set(record["name_uses"])
        if record.get("exported"):
            self.exported_by_file[rel] = set(record["exported"])
        if record.get("dunder_all"):
            self.dunder_all_by_file[rel] = set(record["dunder_all"])
        for raw in record.get("config_uses", []):
            self.config_uses.append(ConfigUse(**raw))
        for raw in record.get("sql_uses", []):
            self.sql_uses.append(SqlUse(**raw))
        for raw in record.get("api_uses", []):
            self.api_uses.append(ApiUse(**raw))
        if record.get("package_imports"):
            self.package_imports_by_file[rel] = {
                pkg: sorted(lines)
                for pkg, lines in record["package_imports"].items()
            }
        if record.get("config_keys"):
            self.config_keys_by_file[rel] = set(record["config_keys"])
        if record.get("db_tables"):
            self.db_tables_by_file[rel] = set(record["db_tables"])
        if record.get("declared_dependencies"):
            self.declared_dependencies_by_file[rel] = set(
                record["declared_dependencies"])
        if record.get("js_fallback") and rel not in self.js_fallback_files:
            self.js_fallback_files.append(rel)
        if rel not in self.files:
            self.files.append(rel)
        if rel not in self.all_files:
            # Records only exist for rule-run files, and every
            # rule-run file is in all_files (all_files ⊇ files).
            self.all_files.append(rel)
        if rebuild:
            self.rebuild_derived()

    # Called by load_file_record. Inputs: rel, rebuild. Returns None. Updates instance state.
    def purge_file(self, rel: str, rebuild: bool = True) -> None:
        """Drop every per-file entry for *rel* (deleted / renamed file).

        Removes its definitions, imports, calls, variables, name
        loads, exports, ``__all__`` entries and config / SQL / API
        uses, plus its entries in the file lists. With
        ``rebuild=True`` (default) the derived sets and reverse
        indexes are rebuilt at once; a bulk loader should pass
        ``rebuild=False`` and call :meth:`rebuild_derived` once.
        """
        # Definitions leave by the per-file index (O(file)); the old
        # code scanned every function's defs for every purge, which
        # made a bulk record load O(n^2) — each load purges first.
        for d in self.functions_by_file.pop(rel, []):
            defs = self.functions.get(d.name)
            if defs:
                defs[:] = [x for x in defs if x is not d]
                if not defs:
                    del self.functions[d.name]
        self.config_uses_by_file.pop(rel, None)
        self.sql_uses_by_file.pop(rel, None)
        self.api_uses_by_file.pop(rel, None)
        self.imports.pop(rel, None)
        self.calls.pop(rel, None)
        self.variables.pop(rel, None)
        self.name_uses_by_file.pop(rel, None)
        self.exported_by_file.pop(rel, None)
        self.dunder_all_by_file.pop(rel, None)
        self.config_uses[:] = [u for u in self.config_uses if u.file != rel]
        self.sql_uses[:] = [u for u in self.sql_uses if u.file != rel]
        self.api_uses[:] = [u for u in self.api_uses if u.file != rel]
        self.package_imports_by_file.pop(rel, None)
        self.config_keys_by_file.pop(rel, None)
        self.db_tables_by_file.pop(rel, None)
        self.declared_dependencies_by_file.pop(rel, None)
        if rel in self.js_fallback_files:
            self.js_fallback_files.remove(rel)
        # Package-import entries are (file, line) pairs.
        self.package_imports = {
            k: [(f, ln) for f, ln in v if f != rel]
            for k, v in self.package_imports.items()
        }
        self.package_imports = {k: v for k, v in self.package_imports.items() if v}
        if rel in self.files:
            self.files.remove(rel)
        if rel in self.all_files:
            self.all_files.remove(rel)
        if rebuild:
            self.rebuild_derived()

    # Called by build, purge_file. Returns None. Updates instance state.
    def rebuild_derived(self) -> None:
        """Rebuild every derived set / index from the per-file data.

        The global sets (``name_uses``, ``dunder_all``,
        ``exported_functions``, ``imported_original_names``) are the
        unions of their per-file maps, and the reverse indexes are
        resolved from the import records. Called once at the end of
        :func:`build` and after any bulk record load / purge.
        """
        # Per-file indexes of the flat lists (Phase 4, perf): the
        # flats stay canonical; the maps are rebuilt here so every
        # path that mutates the flats (build, record load, purge)
        # gets fresh indexes for free, and ``file_record`` stays
        # O(file). Rebuilding is O(table) once, not once per file.
        self.functions_by_file = {}
        for defs in self.functions.values():
            for d in defs:
                self.functions_by_file.setdefault(d.file, []).append(d)
        self.config_uses_by_file = {}
        for u in self.config_uses:
            self.config_uses_by_file.setdefault(u.file, []).append(u)
        self.sql_uses_by_file = {}
        for u in self.sql_uses:
            self.sql_uses_by_file.setdefault(u.file, []).append(u)
        self.api_uses_by_file = {}
        for u in self.api_uses:
            self.api_uses_by_file.setdefault(u.file, []).append(u)
        self.name_uses = set().union(*self.name_uses_by_file.values()) \
            if self.name_uses_by_file else set()
        self.dunder_all = set().union(*self.dunder_all_by_file.values()) \
            if self.dunder_all_by_file else set()
        self.exported_functions = set().union(*self.exported_by_file.values()) \
            if self.exported_by_file else set()
        # Lossless rebuild (Phase 4): config keys and DB tables are
        # the unions of their per-file maps, and the has_* flags
        # follow the file list (a config.json / *.sql file present
        # means the R7 / R8 preconditions hold — the same condition
        # _collect_config_and_tables uses). Package imports are
        # rebuilt from the per-file map when records were loaded;
        # in a fresh build the collectors filled package_imports
        # directly and the per-file map is derived from it instead
        # (so rebuild_derived never wipes a fresh build's data).
        self.config_keys = set().union(*self.config_keys_by_file.values()) \
            if self.config_keys_by_file else set()
        self.db_tables = set().union(*self.db_tables_by_file.values()) \
            if self.db_tables_by_file else set()
        self.declared_dependencies = set().union(
            *self.declared_dependencies_by_file.values()) \
            if self.declared_dependencies_by_file else set()
        if self.package_imports_by_file:
            rebuilt_pkg: dict[str, list[tuple[str, int]]] = {}
            for rel, per_pkg in self.package_imports_by_file.items():
                for pkg, lines in per_pkg.items():
                    rebuilt_pkg.setdefault(pkg, []).extend(
                        (rel, ln) for ln in lines)
            self.package_imports = rebuilt_pkg
        else:
            derived: dict[str, dict[str, list[int]]] = {}
            for pkg, pairs in self.package_imports.items():
                for rel, ln in pairs:
                    derived.setdefault(rel, {}).setdefault(pkg, []).append(ln)
            self.package_imports_by_file = derived
        self.has_config = any(
            Path(f).name == "config.json" for f in self.files)
        self.has_schema = bool(self.db_tables) or any(
            Path(f).suffix.lower() == ".sql" for f in self.files)
        # Import locality (Phase 4): ``is_local`` is a function of
        # the WHOLE file list, not of the files one ``build()`` call
        # happened to collect. An incremental build sees only the
        # changed files, so an import of an unchanged file would
        # wrongly read as non-local there (a fresh full build
        # resolves it from the full list) — breaking R3's wrapper
        # check, R4 and B4 on the incremental path. Recompute it
        # here, from the finished file list, on every rebuild. JS
        # imports are path-based (``./`` / ``/``) and list-independent,
        # so only Python imports are recomputed.
        local_stems = {
            Path(f).stem for f in self.files
            if Path(f).suffix.lower() == ".py"
        }
        local_packages = {
            Path(f).parent.as_posix() for f in self.files
            if Path(f).name == "__init__.py"
        }
        local_packages |= {
            Path(f).stem for f in self.files
            if Path(f).suffix.lower() == ".py"
        }
        for imports in self.imports.values():
            for imp in imports:
                if Path(imp.file).suffix.lower() != ".py":
                    continue
                if imp.module.startswith(".") or imp.level > 0:
                    imp.is_local = True
                else:
                    imp.is_local = _is_local_module(
                        imp.module, local_stems, local_packages)
        # The file lists stay in discovery (sorted POSIX) order even
        # after a record is loaded back in at the end.
        self.files.sort()
        self.all_files.sort()
        originals: set[str] = set()
        for imports in self.imports.values():
            for imp in imports:
                originals.update(imp.source_names)
                if imp.names and not imp.source_names:
                    # Plain ``import x``: the top-level module name.
                    originals.add(imp.module.split(".")[0])
        self.imported_original_names = originals
        self.reverse_imports = {}
        self.name_callers = {}
        resolver = ImportResolver(self.files)
        for importer, imports in self.imports.items():
            for imp in imports:
                target = resolved_local_target(importer, imp, self, resolver)
                if target is not None and target != importer:
                    self.reverse_imports.setdefault(target, set()).add(importer)
        for file, sites in self.calls.items():
            for site in sites:
                self.name_callers.setdefault(site.name, set()).add(file)


# Called by file_record. Inputs: obj. Returns dict.
def _dataclass_dict(obj) -> dict:
    """``dataclasses.asdict`` for one record (plain JSON-able dict)."""
    from dataclasses import asdict

    return asdict(obj)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

# A string is only treated as SQL when it has a real SQL shape.
# The old patterns matched any "UPDATE <word>" / "... FROM <word>",
# so the English docstring "Update a post if the current user is
# the author." was read as UPDATE on table ``a`` (false R8).
# Each statement kind now needs its defining clause:
#   SELECT <cols> FROM <table>
#   INSERT INTO <table> [(cols)] VALUES|SELECT|SET|DEFAULT ...
#   UPDATE <table> SET <col> = ...
#   DELETE FROM <table> [WHERE|RETURNING|USING|;|end]
# and the table name may not be an English article/pronoun
# ("delete from the list", "insert into a ..."). Docstrings are
# additionally skipped at collection time (see _PythonCollector),
# so prose never reaches these patterns from Python at all.
_SQL_TABLE = (
    r"(?:\"?`?\[?[A-Za-z_][\w$]*\"?`?\]?\.)?"
    r"\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?"
)
_SQL_SELECT_RE = re.compile(
    r"\bSELECT\s+(?:DISTINCT\s+|ALL\s+)?[^;]*?\bFROM\s+" + _SQL_TABLE,
    re.IGNORECASE | re.DOTALL,
)
_SQL_INSERT_RE = re.compile(
    r"\bINSERT\s+INTO\s+" + _SQL_TABLE
    + r"\s*(?:\([^)]*\)\s*)?(?:VALUES|SELECT|SET|DEFAULT\s+VALUES|ON\s+CONFLICT)\b",
    re.IGNORECASE | re.DOTALL,
)
_SQL_UPDATE_RE = re.compile(
    r"\bUPDATE\s+(?:OR\s+(?:IGNORE|REPLACE|ABORT|FAIL|ROLLBACK)\s+)?"
    + _SQL_TABLE
    + r"(?:\s+(?:AS\s+)?[A-Za-z_][\w$]*)?\s+SET\s+"
    r"(?:\"?`?\[?[A-Za-z_][\w$]*\"?`?\]?\s*=|\()",
    re.IGNORECASE | re.DOTALL,
)
_SQL_DELETE_RE = re.compile(
    r"\bDELETE\s+FROM\s+" + _SQL_TABLE
    + r"(?:\s+(?:WHERE|RETURNING|USING)\b|\s*;|\s*$)",
    re.IGNORECASE | re.DOTALL,
)
# Words that are never a table name in a real query but are exactly
# what English prose puts after "from" / "into" / "update".
_SQL_NON_TABLE_WORDS = {
    "a", "an", "the", "this", "that", "these", "those", "it", "its",
    "your", "our", "their", "his", "her", "my", "all", "any", "each",
}
# An old-API (R10) use is a string that CONSUMES an external
# versioned API: an absolute URL (scheme + host, or protocol-relative
# //host) whose path carries a /v1/ segment. A bare relative path
# such as '/api/v1' or '/v1' is not evidence of consuming an old
# external API — it is just as likely the project's OWN route
# definition (app.use('/api/v1', ...)), a request to its own app in
# a test, or plain test data — and reporting an invented "v1 will
# shut down" sunset for it was false (2026-12-12 medium/low audit:
# express examples/multi-router, axios buildFullPath.test.js).
# Only the absolute-URL shape is recorded; R10 re-checks the same
# predicate so a cached record from before this fix cannot revive
# a relative-path finding.
#
# The host must also be a REAL host (round-3 audit): reserved /
# example / loopback hosts — example.com/.org/.net and subdomains,
# the RFC 6761 special-use TLDs (.example, .test, .invalid,
# .localhost), localhost, testserver (the fictional host test
# clients use for the app under test), and loopback IPs — can never
# be somebody's retiring v1 API; a /v1/ URL on one is fixture data
# or the project's own route under test (got's example.com
# URL-joining tests, starlette's http://testserver/api/v1/).
_API_V1_URL_RE = re.compile(
    r"(?:https?://|//)([^\s/'\"`?#]+)(?:/[^\s/'\"`?#]*)*/v1(?:/|\?|#|$|[\s'\"`])"
)

_RESERVED_API_HOSTS = {
    "localhost", "testserver", "127.0.0.1", "0.0.0.0", "[::1]", "::1",
}
_RESERVED_API_HOST_SUFFIXES = (
    ".example", ".test", ".invalid", ".localhost", ".testserver",
    ".example.com", ".example.org", ".example.net",
)
_EXAMPLE_API_HOSTS = {"example.com", "example.org", "example.net"}


# Called by is_old_api_url. Inputs: authority. Returns bool.
def _is_reserved_api_host(authority: str) -> bool:
    """True for example / reserved / loopback URL authorities."""
    host = authority.rsplit("@", 1)[-1]  # drop any userinfo
    if host.startswith("["):  # IPv6 literal, maybe with a port
        host = host.split("]", 1)[0] + "]"
    else:
        host = host.split(":", 1)[0]  # drop any port
    host = host.lower().rstrip(".")
    return (
        host in _RESERVED_API_HOSTS
        or host in _EXAMPLE_API_HOSTS
        or host.endswith(_RESERVED_API_HOST_SUFFIXES)
    )


# Called by _scan_string_for_sql_and_api. Inputs: text_value. Returns bool.
def is_old_api_url(text_value: str) -> bool:
    """True when *text_value* contains an absolute URL with a /v1/
    path segment on a real (non-reserved) host (see _API_V1_URL_RE).
    Relative paths and example/testserver/localhost URLs never
    count. A string holding several URLs counts when ANY of them is
    a real old-API URL."""
    return any(
        not _is_reserved_api_host(match.group(1))
        for match in _API_V1_URL_RE.finditer(text_value)
    )
_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?\.)?"
    r"\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?",
    re.IGNORECASE,
)


_EMBEDDED_CREATE_RE = re.compile(
    r"(?:\A|;)(?:\s|--[^\n]*(?:\n|\Z)|/\*.*?\*/)*"
    + _CREATE_TABLE_RE.pattern + r"\s*(?=\(|AS\s+SELECT\b)",
    re.IGNORECASE | re.DOTALL,
)


# Called by walk, _collect_js_regex. Inputs: table, file, name. Returns None.
def _note_name_use(table: SymbolTable, file: str, name: str) -> None:
    """Record a name load globally AND per file (Phase 6 records)."""
    table.name_uses.add(name)
    table.name_uses_by_file.setdefault(file, set()).add(name)


# Called by walk, _collect_js_regex. Inputs: table, file, name. Returns None.
def _note_exported(table: SymbolTable, file: str, name: str) -> None:
    """Record a JS export globally AND per file (Phase 6 records)."""
    table.exported_functions.add(name)
    table.exported_by_file.setdefault(file, set()).add(name)


# Called by walk, visit_Constant. Inputs: text_value, file, line, table. Returns None.
def _scan_string_for_sql_and_api(text_value: str, file: str, line: int, table: SymbolTable):
    """Record SQL-table and old-API uses found inside one string literal.

    Only real SQL shapes count (see the ``_SQL_*_RE`` patterns):
    English prose that merely contains update / delete / select /
    from is not a query. Each (statement, table) pair is recorded
    once per string, however many patterns could see it.
    """
    # Only accept complete, statement-leading declarations. Ignore prose,
    # comments and dynamic identifiers. Per-file ownership lets a cache
    # rebuild remove declarations when a migration is changed or deleted.
    if "create" in text_value.lower():
        for match in _EMBEDDED_CREATE_RE.finditer(text_value):
            table.db_tables_by_file.setdefault(file, set()).add(match.group(2))

    seen: set[tuple[str, str]] = set()
    for statement, pattern in (
        ("SELECT", _SQL_SELECT_RE),
        ("INSERT", _SQL_INSERT_RE),
        ("UPDATE", _SQL_UPDATE_RE),
        ("DELETE", _SQL_DELETE_RE),
    ):
        for match in pattern.finditer(text_value):
            name = match.group(1)
            if name.lower() in _SQL_NON_TABLE_WORDS:
                continue
            key = (statement, name.lower())
            if key in seen:
                continue
            seen.add(key)
            table.sql_uses.append(
                SqlUse(table=name, file=file, line=line, statement=statement)
            )
    if is_old_api_url(text_value):
        table.api_uses.append(ApiUse(url=text_value, file=file, line=line))


# Called by build, rebuild_derived. Inputs: module, local_stems, local_packages. Returns bool.
def _is_local_module(module: str, local_stems: set[str], local_packages: set[str]) -> bool:
    """True if *module*'s top level is a file/package of this project."""
    if not module:
        return False
    top = module.split(".")[0]
    return top in local_stems or top in local_packages


# Select files understood by the Python visitor.
# Called by resolved_local_target. Inputs: rel. Returns bool.
def _is_python_file(rel: str) -> bool:
    return Path(rel).suffix.lower() == ".py"


# Select extensions supported by the JS and TS collectors.
# Called by resolved_local_target. Inputs: rel. Returns bool.
def _is_js_file(rel: str) -> bool:
    return Path(rel).suffix.lower() in {".js", ".jsx", ".ts", ".tsx"}


# ---------------------------------------------------------------------------
# Import resolution — one suffix index per file list (speed, Phase 3)
# ---------------------------------------------------------------------------

# Top-level modules of the Python standard library. An absolute import
# of one of them (``from types import TracebackType``) is stdlib, never
# a project file of the same name — the resolver must not map it to a
# file such as src/click/types.py (see resolve_local_import).
_STDLIB_TOP_LEVELS = frozenset(getattr(sys, "stdlib_module_names", ()))


# Used by rebuild_derived, resolve_local_import.
class ImportResolver:
    """Exact + suffix index over one project file list.

    The old code scanned the whole file list per import
    (``cand in files`` plus a suffix loop over all files) — cheap
    once, but paid per import by R2/R3/R4/B4 and by the reverse-index
    build. The index is built once per file list: every suffix of
    every path maps to the first file (in list order) with that
    suffix, so ``lookup`` answers in O(1) with the same first-match
    semantics as the old scan (exact matches win over suffix
    matches, exactly as before).
    """

    # Inputs: files. Returns None. Updates instance state.
    def __init__(self, files):
        self.files = [Path(f).as_posix() for f in files]
        self.file_set = set(self.files)
        self._suffix: dict[str, str] = {}
        for f in self.files:
            parts = f.split("/")
            for i in range(len(parts)):
                self._suffix.setdefault("/".join(parts[i:]), f)

    # Called by resolve_local_import. Inputs: cand. Returns str | None.
    def lookup(self, cand: str) -> str | None:
        """File whose path is *cand* or ends with ``'/' + cand``.

        Exact matches win (the old code checked ``cand in files``
        before the suffix loop); otherwise the first file in list
        order with that suffix.
        """
        if cand in self.file_set:
            return cand
        return self._suffix.get(cand)

    # Called by resolve_local_import. Inputs: cand. Returns str | None.
    def lookup_exact(self, cand: str) -> str | None:
        """File whose path is exactly *cand*, or None."""
        return cand if cand in self.file_set else None


# Called by resolved_local_target. Inputs: importer_file, imp, table, files, resolver. Returns str
# | None.
def resolve_local_import(importer_file: str, imp, table,
                         files: list[str], resolver: ImportResolver | None = None,
                         ) -> str | None:
    """Resolve a local import to the relative file it points at, or None.

    Same resolution as before, via *resolver* (built from *files*
    when not given): relative imports resolve against the importer's
    directory (exact matches only); absolute imports of a stdlib top
    level resolve exactly or not at all; other absolute imports
    resolve exactly or by suffix (the project may live under a
    wrapper directory, so the files are ``sample-python/db.py``
    while the import says ``db``).
    """
    if resolver is None:
        resolver = ImportResolver(files)
    level = getattr(imp, "level", 0) or 0
    if level > 0 or imp.module.startswith("."):
        # Relative import: resolve against the importer's directory.
        # The collector stores the module without leading dots and the
        # level separately (``from ..x import y`` has level 2).
        base = Path(importer_file).parent
        if imp.module.startswith("."):
            level = len(imp.module) - len(imp.module.lstrip("."))
        for _ in range(level - 1):
            base = base.parent
        rest = imp.module.lstrip(".")
        if rest:
            stems = [rest.replace(".", "/")]
        else:
            # ``from . import submodule``: the submodule is the imported
            # name itself, not the package __init__.
            stems = list(getattr(imp, "source_names", []) or [])
            stems.append("")  # fall back to the package __init__
        for stem in stems:
            candidates = (
                [f"{stem}.py", f"{stem}/__init__.py"] if stem
                else ["__init__.py"]
            )
            for cand in candidates:
                target = (base / cand).as_posix()
                if resolver.lookup_exact(target) is not None:
                    return target
        return None
    top = imp.module.split(".")[0]
    stem = imp.module.replace(".", "/")
    if top in _STDLIB_TOP_LEVELS:
        # An absolute import of a stdlib module is stdlib, not local:
        # ``from types import TracebackType`` inside a package is an
        # absolute import, and a file at src/click/types.py is never
        # importable as bare ``types`` — only a top-level module of
        # that name at the project root would shadow stdlib on
        # sys.path, and that is the only case resolved here.
        for cand in (f"{stem}.py", f"{stem}/__init__.py"):
            if resolver.lookup_exact(cand) is not None:
                return cand
        return None
    for cand in (f"{stem}.py", f"{stem}/__init__.py"):
        found = resolver.lookup(cand)
        if found is not None:
            return found
    return None


# Called by resolved_local_target. Inputs: importer_file, module, files. Returns str | None.
def js_local_target(importer_file: str, module: str,
                    files: list[str]) -> str | None:
    """Resolve a JS/TS relative import to the file it points at, or None."""
    if not module.startswith("."):
        return None
    base = Path(importer_file).parent
    stem = (base / module).as_posix()
    file_set = set(files)
    candidates = [
        stem,  # module already has an extension, e.g. './utils.js'
        f"{stem}.js", f"{stem}.jsx", f"{stem}.ts", f"{stem}.tsx",
        f"{stem}/index.js", f"{stem}/index.ts",
        f"{stem}.d.ts",
    ]
    # TypeScript ESM convention: './types.js' in a .ts source names
    # the compiled output of './types.ts' — resolve the source file
    # (got's barrel re-exports './as-promise/types.js', round-3
    # audit; without this the re-export resolved to nothing).
    for js_ext in (".js", ".jsx", ".mjs", ".cjs"):
        if stem.endswith(js_ext):
            base_stem = stem[: -len(js_ext)]
            candidates.extend(
                f"{base_stem}{ts_ext}"
                for ts_ext in (".ts", ".tsx", ".d.ts"))
            break
    for cand in candidates:
        if cand in file_set:
            return cand
    return None


# Called by rebuild_derived. Inputs: file, imp, table, resolver, files. Returns str | None.
def resolved_local_target(file: str, imp, table,
                          resolver: ImportResolver | None = None,
                          files: list[str] | None = None) -> str | None:
    """Resolve one import to the project file it points at, or None."""
    if _is_python_file(file):
        if not imp.is_local:
            return None
        return resolve_local_import(
            file, imp, table,
            files if files is not None else table.files,
            resolver=resolver)
    if _is_js_file(file):
        return js_local_target(
            file, imp.module, files if files is not None else table.files)
    return None


# ---------------------------------------------------------------------------
# Python collection
# ---------------------------------------------------------------------------


# Called by visit_For, visit_With. Inputs: node. Returns list[str].
def _target_names(node) -> list[str]:
    """Plain variable names bound by an assignment target node."""
    names: list[str] = []
    if isinstance(node, ast.Name):
        names.append(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.extend(_target_names(elt))
    elif isinstance(node, ast.Starred):
        names.extend(_target_names(node.value))
    return names


# Called by visit_FunctionDef. Inputs: decorator_list. Returns bool.
def _is_composite_decorator(decorator_list) -> bool:
    """True when a decorator is a hypothesis-style ``@composite`` /
    ``@st.composite`` (bare, or call-wrapped).

    A composite strategy function receives its first parameter
    (``draw``) injected by the framework, so callers correctly call
    it with one argument fewer than the signature shows — counting
    ``draw`` as required made every correct 0-argument call a false
    R2/B3 (attrs' tests/strategies.py, round-3 audit). Modelled by
    name/attribute, generically: any decorator whose final component
    is ``composite`` injects the first parameter.
    """
    for decorator in decorator_list:
        node = decorator.func if isinstance(decorator, ast.Call) \
            else decorator
        if isinstance(node, ast.Name) and node.id == "composite":
            return True
        if isinstance(node, ast.Attribute) and node.attr == "composite":
            return True
    return False


# Called by visit_Match. Inputs: pattern. Returns set[str].
def _pattern_capture_names(pattern) -> set[str]:
    """Names a ``match`` case pattern binds (see rules.py's copy —
    the collector needs the same set so captures count as defined
    variables / local bindings, not undefined names)."""
    names: set[str] = set()
    for node in ast.walk(pattern):
        if isinstance(node, ast.MatchAs) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchStar) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


# Called by visit_FunctionDef. Inputs: decorator_list. Returns bool.
def _is_overload_decorator(decorator_list) -> bool:
    """True when one of the decorators is ``@overload`` (``typing`` /
    ``typing_extensions``): the def is one signature of an overloaded
    function, not a separate definition."""
    for decorator in decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id == "overload":
            return True
        if isinstance(decorator, ast.Attribute) and decorator.attr == "overload":
            return True
    return False


# Used by _collect_python_tree.
class _PythonCollector(ast.NodeVisitor):
    """Walk one Python file and fill the shared SymbolTable."""

    # Inputs: table, file, tree. Returns None. Updates instance state.
    def __init__(self, table: SymbolTable, file: str,
                 tree: ast.Module | None = None):
        self.table = table
        self.file = file
        # id()s of docstring constants (module / class / function):
        # prose, never code — a docstring saying "Update a post if
        # ..." must not be scanned for SQL or API URLs (false R8).
        self._docstring_ids: set[int] = set()
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef,
                                     ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                    body = getattr(node, "body", [])
                    if body and isinstance(body[0], ast.Expr) \
                            and isinstance(body[0].value, ast.Constant) \
                            and isinstance(body[0].value.value, str):
                        self._docstring_ids.add(id(body[0].value))
        self._function_stack: list[FunctionDef] = []
        self._defined: set[str] = set()
        self._class_depth = 0  # >0 while visiting inside a class body
        # >0 while visiting inside a function body, a class body, an
        # `if` branch or a `try` block: imports there are conditional /
        # lazy (optional), not unconditional top-level imports.
        self._guard_depth = 0
        # Names bound in each enclosing function, innermost last:
        # its parameters plus every name assigned inside it (walrus,
        # assignment, for/with targets). A call to one of these names
        # resolves to the local binding, not to a top-level definition
        # of the same name in another file (see CallSite.locally_bound).
        self._local_stack: list[set[str]] = []

    # Called by visit_Import, visit_ImportFrom. Returns bool.
    def _is_guarded(self) -> bool:
        return self._guard_depth > 0

    # -- bookkeeping ------------------------------------------------------
    # Bind this name only in the active lexical frame.
    # Called by visit_For, visit_With. Inputs: name. Returns None.
    def _define(self, name: str):
        self._defined.add(name)
        if self._local_stack:
            self._local_stack[-1].add(name)

    # Called by _record_call. Inputs: name. Returns bool.
    def _is_locally_bound(self, name: str) -> bool:
        return any(name in scope for scope in self._local_stack)

    # Preserve call-site evidence for arity and unresolved-name checks.
    # Called by visit_Call. Inputs: node. Returns None.
    def _record_call(self, node: ast.Call):
        func = node.func
        name: str | None = None
        is_attr = False
        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
            is_attr = True
        if name is None:
            return
        arg_count: int | None = None
        ambiguous = any(
            isinstance(a, ast.Starred) for a in node.args
        ) or any(kw.arg is None for kw in node.keywords)
        if not ambiguous:
            arg_count = len(node.args) + len(node.keywords)
        site = CallSite(
            name=name,
            file=self.file,
            line=node.lineno,
            col=node.col_offset,
            arg_count=arg_count,
            is_attribute=is_attr,
            locally_bound=self._is_locally_bound(name),
        )
        self.table.calls.setdefault(self.file, []).append(site)
        if self._function_stack:
            self._function_stack[-1].calls.append(name)

    # -- definitions ------------------------------------------------------
    # Keep parameters and local definitions inside the function scope while exposing the function
    # name to its parent.
    # Called by ast.NodeVisitor. Inputs: node. Returns None. Updates instance state.
    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        self._define(node.name)
        args = node.args
        params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        defaults = len(args.defaults)
        required_positional = max(0, len(args.posonlyargs + args.args) - defaults)
        has_varargs = args.vararg is not None or args.kwarg is not None
        positional_count = len(args.posonlyargs + args.args)
        if positional_count and _is_composite_decorator(node.decorator_list):
            # @composite: the framework injects the first parameter
            # (draw), so callers pass one fewer argument than the
            # signature shows (see _is_composite_decorator). The
            # parameter name stays in ``params`` — the body still
            # binds and calls it — only the caller-facing arity
            # drops by one. A call with too many arguments still
            # fires R2/B3 against the reduced maximum.
            positional_count -= 1
            if required_positional:
                required_positional -= 1
        funcdef = FunctionDef(
            name=node.name,
            file=self.file,
            line=node.lineno,
            params=params,
            calls=[],
            has_varargs=has_varargs,
            min_args=required_positional,
            positional_count=positional_count,
            kwonly_count=len(args.kwonlyargs),
            is_method=self._class_depth > 0,
            is_nested=bool(self._function_stack),
            decorated=bool(node.decorator_list),
            is_overload=_is_overload_decorator(node.decorator_list),
        )
        self.table.functions.setdefault(node.name, []).append(funcdef)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in args.defaults + args.kw_defaults:
            if default is not None:
                self.visit(default)
        # The function's own local scope: parameters first, so a call
        # to a parameter name inside the body is locally bound.
        # _define() below adds assigned names to this set too.
        local_scope: set[str] = set(params)
        if args.vararg is not None:
            local_scope.add(args.vararg.arg)
        if args.kwarg is not None:
            local_scope.add(args.kwarg.arg)
        self._local_stack.append(local_scope)
        for param in params:
            self._define(param)
        if node.returns is not None:
            self.visit(node.returns)
        self._function_stack.append(funcdef)
        self._guard_depth += 1
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._guard_depth -= 1
            self._local_stack.pop()
        self._function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    # Separate class-level definitions from module names and method locals.
    # Called by ast.NodeVisitor. Inputs: node. Returns None. Updates instance state.
    def visit_ClassDef(self, node: ast.ClassDef):
        self._define(node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        self._class_depth += 1
        self._guard_depth += 1
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._guard_depth -= 1
            self._class_depth -= 1

    # Keep conditional alternatives distinct when recording bindings and references.
    # Called by ast.NodeVisitor. Inputs: node. Returns None. Updates instance state.
    def visit_If(self, node: ast.If):
        self.visit(node.test)
        self._guard_depth += 1
        try:
            for stmt in node.body:
                self.visit(stmt)
            for stmt in node.orelse:
                self.visit(stmt)
        finally:
            self._guard_depth -= 1

    # Distinguish guarded code from its fallback handlers when resolving definitions.
    # Called by ast.NodeVisitor. Inputs: node. Returns None. Updates instance state.
    def visit_Try(self, node: ast.Try):
        self._guard_depth += 1
        try:
            for stmt in node.body:
                self.visit(stmt)
            for handler in node.handlers:
                self.visit(handler)
            for stmt in node.orelse:
                self.visit(stmt)
            for stmt in node.finalbody:
                self.visit(stmt)
        finally:
            self._guard_depth -= 1

    visit_TryStar = visit_Try

    # Limit parameter bindings to the anonymous function body.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Lambda(self, node: ast.Lambda):
        local_scope: set[str] = set()
        for arg in node.args.args + node.args.kwonlyargs:
            local_scope.add(arg.arg)
        if node.args.vararg is not None:
            local_scope.add(node.args.vararg.arg)
        if node.args.kwarg is not None:
            local_scope.add(node.args.kwarg.arg)
        self._local_stack.append(local_scope)
        try:
            for name in local_scope:
                self._define(name)
            self.visit(node.body)
        finally:
            self._local_stack.pop()

    # -- imports ----------------------------------------------------------
    # Record the visible alias separately from the module being imported.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self._define(bound)
            self.table.imported_original_names.add(alias.name.split(".")[0])
            self.table.imports.setdefault(self.file, []).append(
                Import(module=alias.name, file=self.file, line=node.lineno,
                       guarded=self._is_guarded(),
                       names=[alias.asname or alias.name.split(".")[0]])
            )
            top = alias.name.split(".")[0]
            self.table.package_imports.setdefault(top, []).append(
                (self.file, node.lineno)
            )

    # Resolve the locally visible name even when the imported symbol was renamed.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        names: list[str] = []
        source_names: list[str] = []
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self._define(bound)
            names.append(bound)
            # The original name, before any `as` alias (R5, and the R3
            # wrapper check: `from x import f as g` still imports `f`).
            source_names.append(alias.name)
            self.table.imported_original_names.add(alias.name)
        self.table.imports.setdefault(self.file, []).append(
            Import(module=module, file=self.file, line=node.lineno,
                   guarded=self._is_guarded(), names=names,
                   source_names=source_names, level=node.level)
        )
        if module:
            top = module.split(".")[0]
            self.table.package_imports.setdefault(top, []).append(
                (self.file, node.lineno)
            )

    # -- assignments / other bindings --------------------------------------
    # Read the right side before binding its targets so a later definition cannot justify an
    # earlier use.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Assign(self, node: ast.Assign):
        self.visit(node.value)
        # Module-level `__all__ = ["name", ...]` lists the public API.
        if not self._function_stack and self._class_depth == 0:
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "__all__"
                    and isinstance(node.value, (ast.List, ast.Tuple))
                ):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            self.table.dunder_all.add(elt.value)
                            self.table.dunder_all_by_file.setdefault(
                                self.file, set()).add(elt.value)
        for target in node.targets:
            for name in _target_names(target):
                self._define(name)

    # Separate the annotated binding from its optional value. The annotation does not enforce a
    # runtime type here.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self.visit(node.value)
        for name in _target_names(node.target):
            self._define(name)

    # Track the value and the target binding for a read-modify-write expression.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_AugAssign(self, node: ast.AugAssign):
        self.visit(node.value)
        for name in _target_names(node.target):
            self._define(name)

    # Make a walrus binding visible to subsequent expressions in this scope.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_NamedExpr(self, node: ast.NamedExpr):
        self.visit(node.value)
        self._define(node.target.id)

    # Use the iterable and target separately so the loop body sees its iteration variables.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_For(self, node: ast.For | ast.AsyncFor):
        self.visit(node.iter)
        for name in _target_names(node.target):
            self._define(name)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_For

    # Bind context manager aliases for the body that consumes them.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_With(self, node: ast.With | ast.AsyncWith):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _target_names(item.optional_vars):
                    self._define(name)
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncWith = visit_With

    # Account for the optional exception alias in its handler.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.name:
            self._define(node.name)
        self.generic_visit(node)

    # Record names introduced by patterns before inspecting the corresponding case bodies.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Match(self, node: ast.Match):
        # Capture patterns bind names (case C(a): binds a); define
        # them before walking the case bodies so calls/uses there
        # resolve to the capture, then walk everything for the
        # subject/guard/body loads and calls.
        for case in node.cases:
            for name in _pattern_capture_names(case.pattern):
                self._define(name)
        self.generic_visit(node)

    # Account for the generator target when examining comprehension references.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_comprehension(self, node: ast.comprehension):
        self.visit(node.iter)
        for name in _target_names(node.target):
            self._define(name)
        for cond in node.ifs:
            self.visit(cond)

    # -- calls, config, SQL, API strings -----------------------------------
    # Use the AST context to distinguish a reference from a binding.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Name(self, node: ast.Name):
        # A name that is LOADED anywhere is used there — including when
        # it is passed as a callback, stored in a dict, or assigned to
        # a variable instead of being called directly (R5). Store
        # targets are bindings, not uses, and are not recorded.
        if isinstance(node.ctx, ast.Load):
            self.table.name_uses.add(node.id)
            self.table.name_uses_by_file.setdefault(
                self.file, set()).add(node.id)

    # Use the callee form and its arguments to distinguish a direct call from a method or dynamic
    # dispatch.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Call(self, node: ast.Call):
        self._record_call(node)
        self.generic_visit(node)

    # Collect literal configuration keys for the project-wide R7 comparison.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Subscript(self, node: ast.Subscript):
        if (
            isinstance(node.value, ast.Name)
            and node.value.id == "config"
            and not isinstance(node.ctx, ast.Store)
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            self.table.config_uses.append(
                ConfigUse(key=node.slice.value, file=self.file, line=node.lineno)
            )
        self.generic_visit(node)

    # Retain qualified references for later checks without treating every attribute as a
    # module-level name.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Attribute(self, node: ast.Attribute):
        # ``module.func`` / ``obj.attr`` loads the attribute name too
        # (e.g. ``termui.hidden_prompt_func`` reads that function).
        if isinstance(node.ctx, ast.Load):
            self.table.name_uses.add(node.attr)
            self.table.name_uses_by_file.setdefault(
                self.file, set()).add(node.attr)
        if (
            isinstance(node.value, ast.Name)
            and node.value.id == "config"
            and not isinstance(node.ctx, ast.Store)
        ):
            self.table.config_uses.append(
                ConfigUse(key=node.attr, file=self.file, line=node.lineno)
            )
        self.generic_visit(node)

    # Collect literal evidence for project checks without evaluating a source expression.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str) and id(node) not in self._docstring_ids:
            _scan_string_for_sql_and_api(node.value, self.file, node.lineno, self.table)

    # Called by _collect_python_tree. Returns None. Updates instance state.
    def finish(self):
        self.table.variables[self.file] = self._defined


# Called by build, _collect_python. Inputs: table, file, tree, profiler. Returns None.
def _collect_python_tree(table: SymbolTable, file: str, tree: ast.Module,
                         profiler=None):
    """Collect symbols from an already-parsed Python tree.

    The ``ast_processing`` bucket (the collector walk) is timed here;
    the ``ast.parse`` itself is timed by whoever parsed — either
    :func:`_collect_python` below or the shared scan context
    (:mod:`codescope.scan_context`, Phase 5), so it is never counted
    twice.
    """
    t0 = time.monotonic()
    collector = _PythonCollector(table, file, tree=tree)
    collector.visit(tree)
    collector.finish()
    if profiler is not None:
        profiler.add("ast_processing", (time.monotonic() - t0) * 1000.0,
                     files=1)


# Visit the Python tree and store a compact record that later rules can reuse.
# Called by build. Inputs: table, file, text, profiler. Returns None.
def _collect_python(table: SymbolTable, file: str, text: str, profiler=None):
    # Profiler buckets (no-op when profiler is None): "python_parsing"
    # is the ast.parse call itself, "ast_processing" is the collector
    # walk over the finished tree.
    t0 = time.monotonic()
    tree, _error = parser_mod.parse_python(file, text)
    if profiler is not None:
        profiler.add("python_parsing", (time.monotonic() - t0) * 1000.0,
                     files=1, n_bytes=len(text.encode("utf-8", errors="replace")))
    if tree is None:
        return
    _collect_python_tree(table, file, tree, profiler=profiler)


# ---------------------------------------------------------------------------
# JavaScript / TypeScript collection
# ---------------------------------------------------------------------------

# Reserved words are never identifiers: a "call" named await / yield /
# typeof / new is the keyword, misparsed (e.g. Tree-sitter reads
# ``await (await fetch(u))`` as a call to ``await``). Contextual
# names that ARE valid identifiers (of, get, set, async, static as a
# plain name) are deliberately absent.
_JS_KEYWORDS = {
    "break", "case", "catch", "class", "const", "continue", "debugger",
    "default", "delete", "do", "else", "export", "extends", "finally",
    "for", "function", "if", "import", "in", "instanceof", "new",
    "return", "super", "switch", "this", "throw", "try", "typeof",
    "var", "void", "while", "with", "yield", "await", "enum",
    "implements", "interface", "package", "private", "protected",
    "public", "abstract", "boolean", "byte", "char", "double",
    "final", "float", "goto", "int", "long", "native", "short",
    "synchronized", "transient", "volatile",
}
JS_KEYWORDS = frozenset(_JS_KEYWORDS)

# Names the platform provides without any import or definition.
# Calling one is never an undefined function (R1) and its arity is
# never the project's to check (R2). The old set missed most of
# these — Mocha's before/after hooks, Node's setImmediate /
# queueMicrotask, btoa/atob, encodeURI — which produced 99 false
# R1 findings across two audited repos. Groups: ECMAScript
# built-ins, Node globals, Web platform globals, and the globals
# test runners inject (Mocha BDD/TDD, Jest, Jasmine, Vitest,
# Cypress). rules.py imports this same set (JS_GLOBALS) so the
# collector and the rules can never drift apart again.
_JS_GLOBALS = {
    # ECMAScript built-ins
    "globalThis", "Infinity", "NaN", "undefined", "eval", "isFinite",
    "isNaN", "parseFloat", "parseInt", "decodeURI", "decodeURIComponent",
    "encodeURI", "encodeURIComponent", "escape", "unescape",
    "Object", "Function", "Boolean", "Symbol", "Error",
    "AggregateError", "EvalError", "RangeError", "ReferenceError",
    "SyntaxError", "TypeError", "URIError", "Number", "BigInt",
    "Math", "Date", "String", "RegExp", "Array", "Int8Array",
    "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
    "Int32Array", "Uint32Array", "Float16Array", "Float32Array",
    "Float64Array", "BigInt64Array", "BigUint64Array", "ArrayBuffer",
    "SharedArrayBuffer", "Atomics", "DataView", "JSON", "Promise",
    "Map", "Set", "WeakMap", "WeakSet", "WeakRef",
    "FinalizationRegistry", "Reflect", "Proxy", "Intl", "WebAssembly",
    # Node.js globals
    "Buffer", "process", "console", "setTimeout", "clearTimeout",
    "setInterval", "clearInterval", "setImmediate", "clearImmediate",
    "queueMicrotask", "structuredClone", "fetch", "Blob", "File",
    "FormData", "Headers", "Request", "Response", "URL",
    "URLSearchParams", "TextEncoder", "TextDecoder", "atob", "btoa",
    "crypto", "performance", "Event", "EventTarget", "MessageChannel",
    "MessagePort", "BroadcastChannel", "global", "__dirname",
    "__filename", "require", "module", "exports",
    # Web platform globals
    "window", "self", "document", "navigator", "location", "history",
    "localStorage", "sessionStorage", "alert", "confirm", "prompt",
    "XMLHttpRequest", "HTMLElement", "Element", "Node", "CustomEvent",
    "MutationObserver", "IntersectionObserver", "ResizeObserver",
    "getComputedStyle", "matchMedia", "requestAnimationFrame",
    "cancelAnimationFrame", "requestIdleCallback",
    "cancelIdleCallback", "Image", "Audio", "Option", "Worker",
    "WebSocket", "EventSource", "Notification", "DOMParser",
    "XMLSerializer", "FileReader", "ReadableStream", "WritableStream",
    "TransformStream", "AbortController", "AbortSignal",
    "getSelection", "scrollTo", "scrollBy",
    "postMessage", "addEventListener", "removeEventListener",
    "dispatchEvent",
    # Test-runner injected globals (Mocha BDD + TDD, Jest, Jasmine,
    # Vitest, Cypress): the runner provides them, files never import
    # them, so calling one is not an undefined function.
    "describe", "xdescribe", "fdescribe", "context", "it", "xit",
    "fit", "specify", "test", "xtest", "expect", "before", "after",
    "beforeEach", "afterEach", "beforeAll", "afterAll", "suite",
    "setup", "teardown", "suiteSetup", "suiteTeardown", "jest", "vi",
    "spyOn", "jasmine", "pending", "fail", "cy", "Cypress", "QUnit",
    # Module-system / runtime globals
    "define", "requirejs", "Deno", "Bun",
    # Host-environment globals injected by the embedding runtime,
    # never imported or defined in the file: Web Worker scope
    # (importScripts loads worker scripts; self/postMessage/
    # addEventListener above are the rest of that surface) and
    # PhantomJS page scope (callPhantom / phantom are injected into
    # page.evaluate). Calling one is not an undefined function
    # (lodash's worker + PhantomJS test harness, round-3 audit).
    "importScripts", "callPhantom", "phantom",
}
JS_GLOBALS = frozenset(_JS_GLOBALS)

# Parent node types under which a JS `identifier` CAN be a
# DEFINITION (binding) rather than a use — see the identifier branch
# of the Tree-sitter walk in _collect_js_tree_sitter. Recording a
# definition name as a use would make every function look used
# (R5 never fires).
#
# The parent type alone is NOT enough: several of these parents hold
# a binding AND a use side by side, and the old parent-type-only
# check skipped both — so a function used as a default parameter
# value (``function f(cb = helper)``, axios's readCookie, false R5
# in the 2026-12-12 medium/low audit), as a variable value
# (``const alias = helper``) or as a destructuring default was
# never recorded as used. _js_identifier_is_binding therefore
# checks WHICH FIELD of the parent the identifier sits in: the
# binding field (name / left / pattern) is a definition, every
# other field (value / right) is a use.
_JS_DEF_PARENT_TYPES = {
    "function_declaration", "generator_function_declaration",
    "function_signature", "variable_declarator", "formal_parameters",
    "parameters", "required_parameter", "optional_parameter",
    "rest_pattern", "assignment_pattern", "import_specifier",
    "export_specifier", "class_declaration",
    "abstract_class_declaration", "object_pattern", "array_pattern",
    "pair_pattern", "object_assignment_pattern",
}

# For parents that hold a binding next to a use, the field that
# holds the binding. An identifier in any other field of such a
# parent is a use (default value, assigned value, ...).
_JS_BINDING_FIELD = {
    "function_declaration": "name",
    "generator_function_declaration": "name",
    "function_signature": "name",
    "class_declaration": "name",
    "abstract_class_declaration": "name",
    "variable_declarator": "name",
    "assignment_pattern": "left",
    "required_parameter": "pattern",
    "optional_parameter": "pattern",
    "pair_pattern": "value",
    "object_assignment_pattern": "left",
}


# Called by walk. Inputs: parent, node. Returns bool.
def _js_identifier_is_binding(parent, node) -> bool:
    """True when JS *node* (an identifier) is bound by *parent*,
    rather than read there. See _JS_DEF_PARENT_TYPES above."""
    if parent is None or parent.type not in _JS_DEF_PARENT_TYPES:
        return False
    field = _JS_BINDING_FIELD.get(parent.type)
    if field is None:
        # formal_parameters / parameters / rest_pattern /
        # object_pattern / array_pattern: a direct identifier child
        # is the binding itself (a default inside one of these sits
        # under its own assignment_pattern, handled above).
        return True
    bound = parent.child_by_field_name(field)
    if bound is not None:
        return bound.id == node.id
    # No such field on this grammar version: fall back to position —
    # the binding is the first named child, a use follows it.
    named = [c for c in parent.children if c.is_named]
    return bool(named) and named[0].id == node.id


# Called by _js_param_info, _collect_js_regex. Inputs: body. Returns list[str].
def _regex_destructure_names(body: str) -> list[str]:
    """Names bound by the inside of a ``{...}`` / ``[...]`` pattern
    in the regex fallback: ``{a, b: c, d = 1, ...e}`` binds ``a``,
    ``c``, ``d`` and ``e`` (the key ``b`` is not a binding); ``[x, ,
    y]`` binds ``x`` and ``y``. Nested patterns (``{a: {b}}``) are
    not resolved here — the Tree-sitter path handles those.
    """
    names: list[str] = []
    for part in body.split(","):
        part = part.strip()
        if not part:
            continue
        part = part.split("=", 1)[0].strip()  # drop `= default`
        if ":" in part:  # `{a: b}` binds b, not the key a
            part = part.split(":", 1)[1].strip()
        part = part.lstrip(".")  # `...rest`
        if re.fullmatch(r"[A-Za-z_$][\w$]*", part):
            names.append(part)
    return names


# Called by build, _collect_js_tree_sitter. Inputs: table, file, text, profiler. Returns None.
def _collect_js_regex(table: SymbolTable, file: str, text: str,
                      profiler=None):
    """Fallback JS/TS scan with regular expressions (no Tree-sitter).

    Finds ``function name(``, ``name = (...) =>`` definitions, ``name(``
    calls, ``import`` / ``require`` statements and string literals.
    Less precise than Tree-sitter (e.g. it cannot see method calls
    reliably), but it never crashes and still feeds the cross-file rules.
    Timed as ``ast_processing`` when a profiler is given (the regex
    scan is the collection step for the file, like the Tree-sitter
    walk); there is no separate Tree-sitter parse to time here.
    """
    _regex_t0 = time.monotonic() if profiler is not None else None
    defined: set[str] = set()
    # ``function name(``, ``function* name(`` / ``function*name(``
    # (generators — the old pattern required whitespace after the
    # ``*``), ``async function`` and TS ``declare function`` ambient
    # declarations all define the name.
    for match in re.finditer(
            r"\bfunction(?:\s*\*\s*|\s+)([A-Za-z_$][\w$]*)\s*\(", text):
        name = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        params, after_paren = _add_js_function(
            table, file, name, line, text, match.end())
        # A TypeScript overload signature has no body: after the
        # parameter list (and return-type annotation) comes ``;``,
        # not ``{``.
        is_overload = _js_signature_has_no_body(text, after_paren)
        funcdef = table.functions[name][-1]
        funcdef.is_overload = is_overload
        funcdef.min_args = _apply_jsdoc_optionality(
            funcdef.min_args, params,
            _jsdoc_optional_params(text, match.start()))
        defined.add(name)
        defined.update(params)
    for match in re.finditer(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
        r"(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>",
        text,
    ):
        name = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        # The parameter list is captured by the regex itself: the old
        # code re-scanned from just past `=>`, so it read the arrow
        # BODY as the parameters (`const f = (a, b) => a + b` recorded
        # `['a + b;']`). A parenthesised list is group 2, a bare
        # single parameter (`x => ...`) is group 3.
        if match.group(2) is not None:
            raw_params = _split_js_params(match.group(2))
        elif match.group(3):
            raw_params = [match.group(3)]
        else:
            raw_params = []
        params, min_args, has_varargs, positional_count = _js_param_info(
            raw_params)
        min_args = _apply_jsdoc_optionality(
            min_args, params, _jsdoc_optional_params(text, match.start()))
        table.functions.setdefault(name, []).append(
            FunctionDef(name=name, file=file, line=line, params=params,
                        calls=[], has_varargs=has_varargs,
                        min_args=min_args,
                        positional_count=positional_count)
        )
        defined.add(name)
        defined.update(params)
    for match in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\b", text):
        defined.add(match.group(1))
    # Class declarations and TS ambient declarations
    # (``declare const x``, ``declare class Foo``) bind their name.
    for match in re.finditer(
            r"\bclass\s+([A-Za-z_$][\w$]*)", text):
        defined.add(match.group(1))
    for match in re.finditer(
            r"\bdeclare\s+(?:const|let|var|class|namespace|module)\s+"
            r"([A-Za-z_$][\w$]*)", text):
        defined.add(match.group(1))
    # Destructuring: `const {a, b: c} = x` / `const [x, y] = arr`
    # bind the listed names (same false-R1 fix as the Tree-sitter
    # path, for files Tree-sitter cannot parse).
    for match in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}", text):
        defined.update(_regex_destructure_names(match.group(1)))
    for match in re.finditer(r"\b(?:const|let|var)\s*\[([^\]]*)\]", text):
        defined.update(_regex_destructure_names(match.group(1)))
    for match in re.finditer(r"\bexport\s+(?:default\s+)?function\s+([A-Za-z_$][\w$]*)", text):
        _note_exported(table, file, match.group(1))
    for match in re.finditer(r"\bexport\s+(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)", text):
        _note_exported(table, file, match.group(1))
    # Calls: name(  — skip keywords, definitions and method calls handled below.
    # A name preceded (ignoring whitespace) by "." is a method call
    # (obj.name(): the attribute regex below records it); recording it
    # here too as a bare call made `console.log(...)` look like a call
    # to an undefined function `log` (false R1).
    for match in re.finditer(r"([A-Za-z_$][\w$]*)\s*\(", text):
        name = match.group(1)
        if name in _JS_KEYWORDS:
            continue
        start = match.start()
        # Skip "function name(" / "function* name(" — a definition,
        # not a call.
        before = text[max(0, start - 16):start]
        if re.search(r"\bfunction\s*\*?\s*$", before):
            continue
        stripped_before = text[:start].rstrip()
        if stripped_before.endswith("."):
            continue  # method call: recorded by the attribute pass below
        line = text.count("\n", 0, start) + 1
        col = start - text.rfind("\n", 0, start) - 1
        table.calls.setdefault(file, []).append(
            CallSite(name=name, file=file, line=line, col=col,
                     arg_count=None, is_attribute=False)
        )
        _note_name_use(table, file, name)
    # Attribute calls obj.name( — record the attribute name.
    for match in re.finditer(r"\.\s*([A-Za-z_$][\w$]*)\s*\(", text):
        name = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        table.calls.setdefault(file, []).append(
            CallSite(name=name, file=file, line=line, col=0,
                     arg_count=None, is_attribute=True)
        )
        _note_name_use(table, file, name)
    # Reference positions that are not calls: a function used as a
    # default parameter value (``function f(cb = helper)``), assigned
    # to a variable, stored in an object/array, passed as a callback
    # argument, returned, or exported is USED — R5 must not call it
    # dead (same fix as the Tree-sitter walk; the fallback only ever
    # recorded call sites). Targeted shapes only, so a mere mention
    # in a comment or a property key does not count.
    for func_name in {
        d.name for defs in table.functions.values() for d in defs
        if d.file == file
    }:
        esc = re.escape(func_name)
        use_patterns = (
            rf"=\s*{esc}\b",                    # default / assignment value
            rf":\s*{esc}\s*[,}}]",              # object value
            rf"[\[(,]\s*{esc}\s*[\]),]",        # array element / callback arg
            rf"\breturn\s+{esc}\b",             # returned
            rf"\bexport\s*(?:default\s+{esc}\b|\{{[^}}]*\b{esc}\b)",
        )
        if any(re.search(p, text) for p in use_patterns):
            _note_name_use(table, file, func_name)
    for match in re.finditer(r"\bexport\s*\{([^}]*)\}", text):
        for part in match.group(1).split(","):
            exported_name = part.strip().split(" as ")[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", exported_name):
                _note_exported(table, file, exported_name)
    _collect_js_imports_and_strings(table, file, text)
    for imp in table.imports.get(file, []):
        defined.update(imp.names)
    table.variables[file] = defined | _JS_GLOBALS
    if profiler is not None and _regex_t0 is not None:
        profiler.add("ast_processing",
                     (time.monotonic() - _regex_t0) * 1000.0, files=1)


# Called by _add_js_function, _collect_js_regex. Inputs: text. Returns list[str].
def _split_js_params(text: str) -> list[str]:
    """Split a JS parameter-list string on top-level commas.

    Braces, brackets and nested parentheses do not split: a
    destructured ``{a, b}`` or a default ``{x: 1}`` is one parameter,
    not two. (The old splitter only tracked parentheses, so
    ``function f({a, b}, c)`` became three "parameters".)
    """
    parts: list[str] = []
    buf: list[str] = []
    depth = brace = bracket = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "{":
            brace += 1
            buf.append(ch)
        elif ch == "}":
            brace -= 1
            buf.append(ch)
        elif ch == "[":
            bracket += 1
            buf.append(ch)
        elif ch == "]":
            bracket -= 1
            buf.append(ch)
        elif ch == "," and depth == 0 and brace == 0 and bracket == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


# Called by _add_js_function, _collect_js_regex. Inputs: raw_params. Returns tuple[list[str], int,
# bool, int].
def _js_param_info(raw_params: list[str]) -> tuple[list[str], int, bool, int]:
    """Bound names, required count, varargs flag and positional count
    for a list of raw JS parameter strings.

    A destructured parameter (``{a, b}`` / ``[x, y]``) binds several
    names but takes ONE positional argument; a ``...rest`` parameter
    takes any number and is never required; a parameter with a
    default is optional too.
    """
    names: list[str] = []
    positional_count = 0
    has_varargs = any(p.startswith("...") for p in raw_params)
    for raw in raw_params:
        stripped = raw.strip()
        if stripped.startswith("..."):
            names.append(stripped[3:].split("=")[0].strip())
            positional_count += 1
        elif stripped.startswith(("{", "[")):
            inner = stripped[1:]
            depth2 = 1
            for j, c in enumerate(inner):
                if c in "{[":
                    depth2 += 1
                elif c in "}]":
                    depth2 -= 1
                    if depth2 == 0:
                        inner = inner[:j]
                        break
            names.extend(_regex_destructure_names(inner))
            positional_count += 1
        else:
            names.append(stripped.split("=")[0].strip())
            positional_count += 1
    min_args = sum(
        1 for p in raw_params
        if not p.startswith("...") and "=" not in p
    )
    return names, min_args, has_varargs, positional_count


# Called by jsdoc_min_args, _collect_js_regex. Inputs: text, def_offset. Returns set[str].
def _jsdoc_optional_params(text: str, def_offset: int) -> set[str]:
    """Parameter names a JSDoc block right before a definition marks
    optional: ``@param {string} [fieldName]`` (also
    ``[fieldName=default]`` and the Closure form ``@param {string=}
    fieldName``). Such a parameter is not required, however the
    signature is written — counting it as required made R2 flag
    correct calls that omit it. Only the comment block immediately
    preceding the definition counts: anything but declaration
    keywords (``export`` / ``const`` / ``async`` ...) between the
    comment and the definition means the comment belongs to
    something else."""
    prefix = text[:def_offset]
    end = prefix.rfind("*/")
    if end < 0:
        return set()
    start = prefix.rfind("/**", 0, end)
    if start < 0:
        return set()
    gap = prefix[end + 2:]
    if len(gap) > 160 or any(ch in gap for ch in ";{}()"):
        return set()
    block = prefix[start:end]
    optional: set[str] = set()
    for match in re.finditer(
        r"@(?:param|arg|argument)\s+"
        r"(?:\{([^}]*)\}\s*)?"
        r"(\[[A-Za-z_$][\w$]*(?:=[^\]]*)?\]|[A-Za-z_$][\w$]*)",
        block,
    ):
        type_part = (match.group(1) or "").strip()
        name_part = match.group(2)
        if name_part.startswith("["):
            optional.add(name_part[1:].split("=")[0].rstrip("]").strip())
        elif type_part.endswith("="):
            optional.add(name_part)
    return optional


# Called by jsdoc_min_args, _collect_js_regex. Inputs: min_args, params, optional. Returns int.
def _apply_jsdoc_optionality(min_args: int, params: list[str],
                             optional: set[str]) -> int:
    """Reduce a required-argument count by JSDoc-optional params."""
    if not optional or min_args <= 0:
        return min_args
    return max(0, min_args - len(optional & set(params)))


# Called by _collect_js_regex. Inputs: table, file, name, line, text, after_paren. Returns tuple.
def _add_js_function(table, file, name, line, text, after_paren):
    depth = 1  # after_paren is just past the opening "("
    buf: list[str] = []
    i = after_paren
    while i < len(text):
        ch = text[i]
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    names, min_args, has_varargs, positional_count = _js_param_info(
        _split_js_params("".join(buf)))
    table.functions.setdefault(name, []).append(
        FunctionDef(name=name, file=file, line=line, params=names,
                    calls=[], has_varargs=has_varargs, min_args=min_args,
                    positional_count=positional_count)
    )
    # Index just past the closing ")" of the parameter list, so a
    # caller can tell a body-less overload signature (``;`` follows)
    # from an implementation (``{`` follows). The loop breaks with
    # ``i`` on the closing paren itself.
    return names, i + 1


# Called by _collect_js_regex. Inputs: text, after_paren. Returns bool.
def _js_signature_has_no_body(text: str, after_paren: int) -> bool:
    """True when a JS/TS function declaration has no body: after the
    parameter list (and any ``: return-type`` annotation) comes ``;``
    before any ``{``. That is a TypeScript overload signature, not a
    separate definition. (An object return type such as ``{a: string}``
    on a signature is misread as a body — a known fallback
    imprecision; the Tree-sitter path reads the tree instead.)"""
    for ch in text[after_paren:after_paren + 500]:
        if ch == ";":
            return True
        if ch == "{":
            return False
    return False


_JS_IMPORT_BINDINGS_RE = re.compile(
    r"""import\s+(?:type\s+)?(?:([A-Za-z_$][\w$]*)\s*,?\s*)?"""
    r"""(?:\*\s+as\s+([A-Za-z_$][\w$]*))?(?:\{([^}]*)\})?"""
)


# Called by walk, _collect_js_imports_and_strings. Inputs: statement_text. Returns list[str].
def _js_import_binding_names(statement_text: str) -> list[str]:
    """Binding names an import statement brings into scope.

    ``import def, {a, b as c} from 'm'`` binds ``def``, ``a`` and ``c``.
    Type-only imports (``import type ...``) bind type names, which are
    also returned — calling one as a value is a separate problem.
    """
    match = _JS_IMPORT_BINDINGS_RE.search(statement_text)
    if not match:
        return []
    names: list[str] = []
    if match.group(1):
        names.append(match.group(1))
    if match.group(2):
        names.append(match.group(2))
    if match.group(3):
        for part in match.group(3).split(","):
            part = part.strip()
            if not part:
                continue
            if " as " in part:
                names.append(part.split(" as ", 1)[1].strip())
            else:
                names.append(part)
    return names


# Called by walk, _collect_js_imports_and_strings. Inputs: statement_text. Returns list[str].
def _js_import_source_names(statement_text: str) -> list[str]:
    """Original names a JS/TS import brings in, before any ``as`` alias.

    ``import def, {a, b as c} from 'm'`` imports ``def``, ``a`` and
    ``b``. A namespace import (``import * as ns``) brings in no single
    name, so it contributes nothing — same rule as the R3 wrapper
    check for Python.
    """
    match = _JS_IMPORT_BINDINGS_RE.search(statement_text)
    if not match:
        return []
    names: list[str] = []
    if match.group(1):
        names.append(match.group(1))
    if match.group(3):
        for part in match.group(3).split(","):
            part = part.strip()
            if not part:
                continue
            if " as " in part:
                names.append(part.split(" as ", 1)[0].strip())
            else:
                names.append(part)
    return names


# Called by _collect_js_imports_and_strings. Inputs: statement_text. Returns list[str].
def _js_reexport_source_names(statement_text: str) -> list[str]:
    """Original names a re-export pulls from its source module.

    ``export {a, b as c} from 'm'`` / ``export type {a} from 'm'``
    re-export ``a`` and ``b``; the star forms (``export * from``,
    ``export type * from``, ``export * as ns from``) name no single
    original. A re-export binds nothing locally (see
    Import.is_reexport); the source names only record which
    definitions of the source module are used (R5).
    """
    match = re.search(r"\{([^}]*)\}", statement_text)
    if not match:
        return []
    names: list[str] = []
    for part in match.group(1).split(","):
        part = part.strip()
        if not part:
            continue
        part = re.sub(r"^type\s+", "", part)  # inline `export {type X}`
        names.append(part.split(" as ", 1)[0].strip())
    return [n for n in names if re.fullmatch(r"[A-Za-z_$][\w$]*", n)]


# Called by _collect_js_regex. Inputs: table, file, text. Returns None.
def _collect_js_imports_and_strings(table: SymbolTable, file: str, text: str):
    for match in re.finditer(
        r"""import\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]""", text
    ):
        _record_js_import(table, file, match.group(1),
                          text.count("\n", 0, match.start()) + 1,
                          names=_js_import_binding_names(match.group(0)),
                          source_names=_js_import_source_names(match.group(0)))
    # Re-exports: `export {x} from 'm'`, `export * from 'm'`,
    # `export * as ns from 'm'`, and the type-only forms
    # `export type {x} from 'm'` / `export type * from 'm'` are real
    # module dependencies — without recording them the import graph
    # never sees the barrel file's sources (round-3 audit).
    for match in re.finditer(
        r"""export\s+(?:type\s+)?(?:\*|\{[^}]*\})"""
        r"""(?:\s+as\s+[A-Za-z_$][\w$]*)?\s+from\s+['"]([^'"]+)['"]""",
        text,
    ):
        _record_js_import(
            table, file, match.group(1),
            text.count("\n", 0, match.start()) + 1,
            source_names=_js_reexport_source_names(match.group(0)),
            is_reexport=True)
    for match in re.finditer(r"""require\(\s*['"]([^'"]+)['"]\s*\)""", text):
        _record_js_import(table, file, match.group(1),
                          text.count("\n", 0, match.start()) + 1)
    for match in re.finditer(r"""['"]([^'"]*(?:/v1/|SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM)[^'"]*)['"]""", text):
        value = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        _scan_string_for_sql_and_api(value, file, line, table)


# Called by walk, _collect_js_imports_and_strings. Inputs: table, file, module, line, names,
# source_names, is_reexport. Returns None.
def _record_js_import(table: SymbolTable, file: str, module: str, line: int,
                      names: list[str] | None = None,
                      source_names: list[str] | None = None,
                      is_reexport: bool = False):
    is_local = module.startswith(".") or module.startswith("/")
    table.imports.setdefault(file, []).append(
        Import(module=module, file=file, line=line, is_local=is_local,
               names=list(names or []),
               source_names=list(source_names or []),
               is_reexport=is_reexport)
    )
    if not is_local:
        if module.startswith("@"):
            parts = module.split("/")
            top = "/".join(parts[:2]) if len(parts) >= 2 else module
        else:
            top = module.split("/")[0]
        table.package_imports.setdefault(top, []).append((file, line))


# ---------------------------------------------------------------------------
# JS/TS scope + guarded-parameter analysis (round-3 audit, koa)
# ---------------------------------------------------------------------------
#
# Two name-resolution facts the Tree-sitter walk used to miss:
#
# - A call to a name bound in an enclosing function — above all a
#   PARAMETER that shadows a same-named function elsewhere
#   (``function temporaryDirectory(run) { return run(directory); }``)
#   — resolves to that local binding, not to the other file's
#   function. Python collection already records this
#   (CallSite.locally_bound); JS collection now does too, with a
#   scope stack (module scope excludes import bindings: a call to an
#   imported function must still be arity-checked against its
#   definition).
#
# - A trailing parameter whose every use is guarded — tested for
#   truthiness, dereferenced only in the branch where it is defined,
#   optional-chained, coalesced, or passed through to a same-file
#   function at a position that is itself optional — is optional by
#   design, however the signature is written. Omitting it is not an
#   arity error (koa's render(run, report, artifact), where artifact
#   is only ever used as ``artifact ? ... : undefined`` in the
#   helper it is passed to). Its effective min_args drops, exactly
#   as JSDoc optionality already drops it. A trailing parameter
#   dereferenced unguarded stays required: the true shape still
#   fires R2.

_JS_FUNCTION_NODE_TYPES = {
    "function_declaration", "generator_function_declaration",
    "function_signature", "arrow_function", "function_expression",
    "function", "generator_function", "method_definition",
}


# Slice the original UTF-8 buffer by native byte offsets before decoding the selected lexeme.
# Called by walk, visit. Inputs: node, text_bytes. Returns str.
def _js_text(node, text_bytes: bytes) -> str:
    return text_bytes[node.start_byte:node.end_byte].decode(
        "utf-8", errors="replace")


# Called by walk, _collect_js_tree_sitter. Inputs: func_node, text_bytes. Returns list[dict].
def _js_param_positions(func_node, text_bytes: bytes) -> list[dict]:
    """One entry per positional parameter of a JS/TS function node:
    ``{name, required, rest, default_node}``. ``name`` is None for a
    destructured parameter (several bindings, one position);
    ``required`` is False for optional (``b?: T``), defaulted and
    rest parameters."""
    params_node = func_node.child_by_field_name("parameters")
    if params_node is None:
        # Bare single parameter: ``x => ...`` (the identifier is a
        # direct child, or the parameters field itself).
        for child in func_node.children:
            if child.type == "identifier":
                return [{"name": _js_text(child, text_bytes),
                         "required": True, "rest": False,
                         "default_node": None}]
        return []
    if params_node.type == "identifier":
        return [{"name": _js_text(params_node, text_bytes),
                 "required": True, "rest": False, "default_node": None}]
    positions: list[dict] = []
    for child in params_node.children:
        if not child.is_named:
            continue
        entry = {"name": None, "required": True, "rest": False,
                 "default_node": None}
        if child.type == "identifier":
            entry["name"] = _js_text(child, text_bytes)
        elif child.type in ("object_pattern", "array_pattern"):
            pass  # destructured: one position, no single name
        elif child.type == "required_parameter":
            pat = child.child_by_field_name("pattern")
            if pat is not None and pat.type == "identifier":
                entry["name"] = _js_text(pat, text_bytes)
            elif pat is not None and pat.type == "rest_pattern":
                entry["required"] = False
                entry["rest"] = True
                entry["name"] = _ts_param_name(child, text_bytes)
            value = child.child_by_field_name("value")
            if value is not None:  # TS parameter with a default
                entry["required"] = False
                entry["default_node"] = value
        elif child.type == "optional_parameter":
            entry["required"] = False
            pat = child.child_by_field_name("pattern")
            if pat is not None and pat.type == "identifier":
                entry["name"] = _js_text(pat, text_bytes)
            entry["default_node"] = child.child_by_field_name("value")
        elif child.type == "assignment_pattern":
            entry["required"] = False
            left = child.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                entry["name"] = _js_text(left, text_bytes)
            entry["default_node"] = child.child_by_field_name("right")
        elif child.type == "rest_pattern":
            entry["required"] = False
            entry["rest"] = True
            entry["name"] = _ts_param_name(child, text_bytes)
        positions.append(entry)
    return positions


# Identify bindings needed to distinguish locally defined names from unresolved calls.
# Called by walk, _collect_js_tree_sitter. Inputs: root, text_bytes. Returns set[str].
def _js_scope_bindings(root, text_bytes: bytes) -> set[str]:
    """Names declared in *root*'s own scope (module or function body).

    Variable declarations (incl. destructuring), function and class
    declaration names, catch parameters and for-in lexical bindings,
    without entering nested functions (their bindings are theirs).
    Import bindings are NOT collected (ES imports, and require-rooted
    declarators ``const {f} = require('./m')`` alike): a call to an
    imported name must remain checkable against its definition.
    Hoisting is approximated as whole-scope, which is exact for
    ``var``/function declarations and only ever suppresses an R2
    against a same-named function in another file for let/const.
    """
    names: set[str] = set()

    # Called by visit. Inputs: value. Returns bool.
    def is_require_rooted(value) -> bool:
        """``require('m')`` or ``require('m').prop``: an import-like
        binding, not a local shadow — a call to it must stay
        arity-checkable against the defining file, exactly like an
        ES import binding."""
        if value is None:
            return False
        if value.type == "member_expression":
            return is_require_rooted(
                value.child_by_field_name("object"))
        if value.type != "call_expression":
            return False
        func = value.child_by_field_name("function")
        return func is not None and func.type == "identifier" \
            and _js_text(func, text_bytes) == "require"

    # Traverse child records within the enclosing collector, preserving its scope and accumulated
    # evidence.
    # Called by visit_If, visit_Try. Inputs: node. Returns None.
    def visit(node):
        ntype = node.type
        if node is not root and ntype in _JS_FUNCTION_NODE_TYPES:
            if ntype in ("function_declaration",
                         "generator_function_declaration",
                         "function_signature"):
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    names.add(_js_text(name_node, text_bytes))
            return  # nested scope: do not enter
        if ntype == "variable_declarator":
            name_node = node.child_by_field_name("name")
            if name_node is not None and not is_require_rooted(
                    node.child_by_field_name("value")):
                if name_node.type == "identifier":
                    names.add(_js_text(name_node, text_bytes))
                elif name_node.type in ("object_pattern", "array_pattern"):
                    names.update(_ts_pattern_bindings(name_node, text_bytes))
        elif ntype in ("class_declaration", "abstract_class_declaration"):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                names.add(_js_text(name_node, text_bytes))
            return  # methods are nested scopes
        elif ntype == "catch_clause":
            param = node.child_by_field_name("parameter")
            if param is not None:
                if param.type == "identifier":
                    names.add(_js_text(param, text_bytes))
                elif param.type in ("object_pattern", "array_pattern"):
                    names.update(_ts_pattern_bindings(param, text_bytes))
        elif ntype == "for_in_statement":
            if any(c.type in ("const", "let", "var") for c in node.children):
                left = node.child_by_field_name("left")
                if left is not None:
                    if left.type == "identifier":
                        names.add(_js_text(left, text_bytes))
                    elif left.type in ("object_pattern", "array_pattern"):
                        names.update(_ts_pattern_bindings(left, text_bytes))
        for child in node.children:
            visit(child)

    visit(root)
    return names


# Called by walk, cond_ok. Inputs: node, name, text_bytes.
def _js_guard_polarity(node, name: str, text_bytes: bytes):
    """What *node* being true says about parameter *name*.

    True: name is defined/truthy in the true branch. False: name is
    undefined/falsy there (so the false branch has it defined).
    None: the condition says nothing usable about name.
    """
    ntype = node.type
    if ntype == "identifier":
        return True if _js_text(node, text_bytes) == name else None
    if ntype == "parenthesized_expression":
        named = [c for c in node.children if c.is_named]
        return _js_guard_polarity(named[0], name, text_bytes) \
            if len(named) == 1 else None
    if ntype == "unary_expression":
        op = node.children[0].type if node.children else ""
        arg = node.child_by_field_name("argument")
        if op == "!" and arg is not None:
            inner = _js_guard_polarity(arg, name, text_bytes)
            return None if inner is None else not inner
        return None
    if ntype == "member_expression":
        obj = node.child_by_field_name("object")
        if obj is not None and obj.type == "identifier" \
                and _js_text(obj, text_bytes) == name \
                and not any(c.type == "optional_chain"
                            for c in node.children):
            return True  # p.id being truthy implies p is defined
        return None
    if ntype == "binary_expression":
        op_node = node.child_by_field_name("operator")
        op = _js_text(op_node, text_bytes) if op_node is not None else ""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return None
        if op in ("&&", "||"):
            lp = _js_guard_polarity(left, name, text_bytes)
            rp = _js_guard_polarity(right, name, text_bytes)
            if op == "&&":
                # True branch: both sides true.
                if lp is not None:
                    return lp
                return rp
            # True branch: at least one side true — only a polarity
            # both sides agree on is known.
            return lp if lp is not None and lp == rp else None
        if op in ("===", "!==", "==", "!="):
            for side, other in ((left, right), (right, left)):
                is_name = side.type == "identifier" \
                    and _js_text(side, text_bytes) == name
                is_typeof_name = side.type == "unary_expression" \
                    and side.children and side.children[0].type == "typeof" \
                    and (arg := side.child_by_field_name("argument")) \
                    is not None and arg.type == "identifier" \
                    and _js_text(arg, text_bytes) == name
                other_text = _js_text(other, text_bytes).strip("\"'")
                if is_name and other_text in ("undefined", "null"):
                    return op in ("!==", "!=")
                if is_typeof_name and other_text == "undefined":
                    return op in ("!==", "!=")
        return None
    return None


# Called by _collect_js_tree_sitter. Inputs: body, name, text_bytes, pass_through_ok. Returns bool.
def _js_param_uses_guarded(body, name: str, text_bytes: bytes,
                           pass_through_ok) -> bool:
    """True when every use of parameter *name* in *body* is guarded.

    Guarded: a truthiness/typeof/undefined test itself, a use in the
    branch where the test proves the parameter defined, an optional
    chain (``p?.id`` / ``p?.()``), the left of ``??``, a use after an
    early-return guard, or a pass-through argument to a same-file
    function at an already-optional position (*pass_through_ok*
    decides). Anything else — a bare dereference, return, arithmetic,
    storing it — is an unguarded use and the parameter stays
    required. No uses at all is guarded (omitting it cannot break
    anything). Uses inside a nested function that rebinds the name
    are that function's, not this parameter's; a closure capturing
    the parameter is judged unguarded (it may run any time).
    """

    # Called by walk, cond_ok. Inputs: node. Returns bool.
    def is_name(node) -> bool:
        return node.type == "identifier" \
            and _js_text(node, text_bytes) == name

    # Called by walk. Inputs: node. Returns bool.
    def cond_ok(node) -> bool:
        """Uses inside a condition position: testing the parameter
        itself is safe; anything more is judged normally."""
        ntype = node.type
        if is_name(node):
            return True
        if ntype == "parenthesized_expression":
            named = [c for c in node.children if c.is_named]
            return len(named) == 1 and cond_ok(named[0])
        if ntype == "unary_expression":
            op = node.children[0].type if node.children else ""
            arg = node.child_by_field_name("argument")
            if arg is None:
                return True
            if op == "typeof":
                return is_name(arg) or walk(arg, False)
            if op == "!":
                return cond_ok(arg)
            return walk(node, False)
        if ntype == "binary_expression":
            op_node = node.child_by_field_name("operator")
            op = _js_text(op_node, text_bytes) if op_node is not None else ""
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                return walk(node, False)
            if op == "&&":
                return cond_ok(left) and walk(
                    right, _js_guard_polarity(left, name, text_bytes) is True)
            if op == "||":
                return cond_ok(left) and cond_ok(right)
            if op in ("===", "!==", "==", "!=") and (
                    is_name(left) or is_name(right)):
                other = right if is_name(left) else left
                if _js_text(other, text_bytes).strip("\"'") in (
                        "undefined", "null"):
                    return True
        return walk(node, False)

    # Called by walk. Inputs: node. Returns bool.
    def exits(node) -> bool:
        """Statement definitely leaves the function (return/throw)."""
        if node.type in ("return_statement", "throw_statement"):
            return True
        if node.type == "statement_block":
            named = [c for c in node.children if c.is_named]
            return bool(named) and exits(named[-1])
        return False

    # Traverse child records within the enclosing collector, preserving its scope and accumulated
    # evidence.
    # Called by cond_ok, __init__. Inputs: node, guarded. Returns bool.
    def walk(node, guarded: bool) -> bool:
        ntype = node.type
        if is_name(node):
            return guarded
        if ntype in _JS_FUNCTION_NODE_TYPES:
            # Nested function: shadowed name -> its uses are not this
            # parameter's; a capturing closure is judged unguarded.
            nested_params = {
                p["name"] for p in _js_param_positions(node, text_bytes)
            }
            if name in nested_params:
                return True
            skip = {getattr(node.child_by_field_name("parameters"), "id", None),
                    getattr(node.child_by_field_name("name"), "id", None)}
            return all(walk(c, False) for c in node.children
                       if c.is_named and c.id not in skip)
        if ntype == "statement_block":
            current = guarded
            for child in node.children:
                if not child.is_named:
                    continue
                if not walk(child, current):
                    return False
                if child.type == "if_statement" and not current:
                    cond = child.child_by_field_name("condition")
                    consequence = child.child_by_field_name("consequence")
                    alternative = child.child_by_field_name("alternative")
                    if cond is None:
                        continue
                    polarity = _js_guard_polarity(cond, name, text_bytes)
                    # if (!p) return ...;  -> p is defined below.
                    # if (p) {...} else return ...; -> same.
                    if polarity is False and consequence is not None \
                            and exits(consequence) and alternative is None:
                        current = True
                    elif polarity is True and alternative is not None \
                            and exits(alternative):
                        current = True
            return True
        if ntype == "ternary_expression":
            cond = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if cond is None or not cond_ok(cond):
                return False
            polarity = _js_guard_polarity(cond, name, text_bytes)
            if consequence is not None and not walk(
                    consequence, guarded or polarity is True):
                return False
            if alternative is not None and not walk(
                    alternative, guarded or polarity is False):
                return False
            return True
        if ntype == "if_statement":
            cond = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if cond is None or not cond_ok(cond):
                return False
            polarity = _js_guard_polarity(cond, name, text_bytes)
            if consequence is not None and not walk(
                    consequence, guarded or polarity is True):
                return False
            if alternative is not None and not walk(
                    alternative, guarded or polarity is False):
                return False
            return True
        if ntype == "binary_expression":
            op_node = node.child_by_field_name("operator")
            op = _js_text(op_node, text_bytes) if op_node is not None else ""
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                return all(walk(c, guarded) for c in node.children
                           if c.is_named)
            if op == "&&":
                return cond_ok(left) and walk(
                    right, guarded
                    or _js_guard_polarity(left, name, text_bytes) is True)
            if op == "||":
                return cond_ok(left) and walk(right, guarded)
            if op == "??":
                # p ?? fallback: the left use is the test itself.
                left_ok = is_name(left) or walk(left, guarded)
                return left_ok and walk(right, guarded)
            if op in ("===", "!==", "==", "!=") and (
                    is_name(left) or is_name(right)):
                other = right if is_name(left) else left
                if _js_text(other, text_bytes).strip("\"'") in (
                        "undefined", "null"):
                    return True
            return walk(left, guarded) and walk(right, guarded)
        if ntype == "unary_expression":
            op = node.children[0].type if node.children else ""
            arg = node.child_by_field_name("argument")
            if arg is None:
                return True
            if op == "typeof":
                return is_name(arg) or walk(arg, guarded)
            if op == "!":
                return cond_ok(arg)
            return walk(arg, guarded)
        if ntype == "member_expression":
            obj = node.child_by_field_name("object")
            if obj is not None and is_name(obj) and any(
                    c.type == "optional_chain" for c in node.children):
                return True  # p?.id
            return all(walk(c, guarded) for c in node.children if c.is_named)
        if ntype == "call_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            optional = any(c.type == "optional_chain"
                           for c in node.children)
            if func is not None and is_name(func):
                if not (guarded or optional):
                    return False  # calling the parameter unguarded
            elif func is not None and not walk(func, guarded):
                return False
            if args_node is not None:
                callee = _js_text(func, text_bytes) \
                    if func is not None and func.type == "identifier" \
                    else None
                position = 0
                for arg in args_node.children:
                    if not arg.is_named:
                        continue
                    if is_name(arg) and callee is not None \
                            and pass_through_ok(callee, position):
                        position += 1
                        continue  # passed to an optional position
                    if not walk(arg, guarded):
                        return False
                    position += 1
            return True
        if ntype == "shorthand_property_identifier":
            return guarded or _js_text(node, text_bytes) != name
        return all(walk(c, guarded) for c in node.children if c.is_named)

    return walk(body, False)


# Called by build. Inputs: table, file, text, profiler, tree. Returns None.
def _collect_js_tree_sitter(table: SymbolTable, file: str, text: str,
                            profiler=None, tree=None):
    """JS/TS collection using the Tree-sitter tree.

    With *tree* given (the shared scan context, Phase 5) the stored
    tree is used and nothing is re-parsed; otherwise the file is
    parsed here and the ``tree_sitter_parsing`` bucket is timed.
    When there is no tree at all (Tree-sitter unavailable, or the
    file failed to parse) the regex fallback runs instead, exactly
    as before.
    """
    if tree is None:
        t0 = time.monotonic()
        tree, _error = parser_mod.parse_js(file, text)
        if profiler is not None:
            profiler.add("tree_sitter_parsing",
                         (time.monotonic() - t0) * 1000.0, files=1,
                         n_bytes=len(text.encode("utf-8", errors="replace")))
    if tree is None:
        _collect_js_regex(table, file, text, profiler=profiler)
        table.js_fallback_files.append(file)
        return
    defined: set[str] = set()
    # Tree-sitter offsets are BYTE offsets into the UTF-8 encoding, but
    # `text` is a str (character offsets). Slicing the str by byte
    # offsets silently returns shifted garbage for any file with a
    # non-ASCII character before the node (an emoji in a test file made
    # every later name wrong: 'document.createElement' came out as
    # 'ateElement(fixture)),\n'). Slice the bytes and decode instead.
    text_bytes = text.encode("utf-8", errors="replace")

    # Called by walk. Inputs: node. Returns str.
    def node_text(node) -> str:
        return text_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="replace"
        )

    # Called by walk. Inputs: node, params, min_args. Returns _apply_jsdoc_optionality result.
    def jsdoc_min_args(node, params, min_args):
        """min_args reduced by JSDoc-optional params (see
        _jsdoc_optional_params). Only the last few KB before the
        definition are decoded — the comment block sits there."""
        start = node.start_byte
        prefix = text_bytes[max(0, start - 8192):start].decode(
            "utf-8", errors="replace")
        return _apply_jsdoc_optionality(
            min_args, params, _jsdoc_optional_params(prefix, len(prefix)))

    # (funcdef, function node) pairs for the guarded-trailing-
    # parameter pass after the walk (see _js_param_uses_guarded).
    js_func_nodes: list[tuple[FunctionDef, object]] = []

    # Traverse child records within the enclosing collector, preserving its scope and accumulated
    # evidence.
    # Called by cond_ok, __init__. Inputs: node, current_func, parent, scopes. Returns None.
    def walk(node, current_func: FunctionDef | None = None,
             parent=None, scopes: tuple = ()):
        ntype = node.type
        parent_type = parent.type if parent is not None else None
        if ntype in _JS_FUNCTION_NODE_TYPES:
            # Push this function's scope (parameters + declarations
            # in its body) so a call to a locally bound name — a
            # parameter shadowing a same-named function elsewhere —
            # is recorded locally_bound, as Python collection does.
            body = node.child_by_field_name("body")
            own_scope = {
                p["name"] for p in _js_param_positions(node, text_bytes)
                if p["name"]
            }
            # Destructured parameters bind their pattern names too.
            own_scope.update(_ts_params(node, text_bytes)[0])
            if body is not None:
                own_scope.update(_js_scope_bindings(body, text_bytes))
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.type == "identifier":
                own_scope.add(node_text(name_node))  # recursion
            scopes = scopes + (frozenset(own_scope),)
        elif ntype == "catch_clause":
            param = node.child_by_field_name("parameter")
            catch_names: set[str] = set()
            if param is not None:
                if param.type == "identifier":
                    catch_names.add(node_text(param))
                elif param.type in ("object_pattern", "array_pattern"):
                    catch_names.update(
                        _ts_pattern_bindings(param, text_bytes))
            scopes = scopes + (frozenset(catch_names),)
        if ntype in ("function_declaration",
                     "generator_function_declaration",
                     "function_signature"):
            # generator_function_declaration: ``async function*
            # name()`` — the old walk only knew function_declaration,
            # so a generator's name read as undefined at every call
            # (false R1). function_signature: a TS ambient
            # declaration (``declare function name(...): void;``) or
            # overload signature — it declares the name just the
            # same. Both are hoisted/same-scope definitions: the
            # defined set is whole-file, so a call textually before
            # the definition resolves too.
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = node_text(name_node)
                params, min_args, has_varargs, positional_count = _ts_params(
                    node, text_bytes)
                min_args = jsdoc_min_args(node, params, min_args)
                # A TypeScript overload signature has no body (no
                # statement_block): it is one signature of the function,
                # not a separate definition.
                has_body = any(
                    c.type == "statement_block" for c in node.children
                )
                funcdef = FunctionDef(
                    name=name, file=file,
                    line=node.start_point[0] + 1, params=params, calls=[],
                    has_varargs=has_varargs, min_args=min_args,
                    positional_count=positional_count,
                    is_nested=current_func is not None,
                    is_overload=not has_body,
                )
                table.functions.setdefault(name, []).append(funcdef)
                js_func_nodes.append((funcdef, node))
                defined.add(name)
                defined.update(params)
                current_func = funcdef
        elif ntype in ("variable_declarator",):
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node is not None and name_node.type == "identifier":
                defined.add(node_text(name_node))
                if value_node is not None and value_node.type in (
                    "arrow_function", "function_expression", "function",
                    "generator_function",
                ):
                    name = node_text(name_node)
                    params, min_args, has_varargs, positional_count = _ts_params(
                        value_node, text_bytes)
                    min_args = jsdoc_min_args(node, params, min_args)
                    funcdef = FunctionDef(
                        name=name, file=file,
                        line=node.start_point[0] + 1, params=params, calls=[],
                        has_varargs=has_varargs, min_args=min_args,
                        positional_count=positional_count,
                        is_nested=current_func is not None,
                    )
                    table.functions.setdefault(name, []).append(funcdef)
                    js_func_nodes.append((funcdef, value_node))
                    defined.update(params)
                    current_func = funcdef
            elif name_node is not None and name_node.type in (
                "object_pattern", "array_pattern"
            ):
                # Destructuring: `const {a, b: c} = x`, `const [x] = y`.
                # The names are bindings, not uses — without this they
                # read as undefined (false R1, e.g. meow `isRequired`).
                defined.update(
                    _ts_pattern_bindings(name_node, text_bytes))
        elif ntype in ("class_declaration", "abstract_class_declaration"):
            # ``class Foo {}`` / ``declare class Foo {}`` binds Foo.
            # Only the name is recorded (not a FunctionDef): a class
            # is not a dead function when uncalled.
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                defined.add(node_text(name_node))
        elif ntype == "method_definition":
            # Class/object methods: `async race(createBodyPromise) {}`
            # — the walk had no method branch at all, so a method's
            # parameters read as undefined (false R1, e.g. ky's
            # `createBodyPromise`, `operation`). Only the parameter
            # names are collected here; the calls inside are
            # attributed by the existing function branches.
            defined.update(_ts_params(node, text_bytes)[0])
        elif ntype == "for_in_statement":
            # `for (const [a, b] of xs)` / `for (const {a} of xs)`:
            # the pattern is a DIRECT child of the for-in statement
            # (no variable_declarator wraps it), so the declarator
            # branch never saw it — ky's `guard`, `send`, `build`,
            # `compress`, `formatDate`, `takeBody`, `makeHookResult`
            # all read as undefined. Only the declaration form
            # (`const`/`let`/`var` present) binds names; a bare
            # `for (x of y)` assigns to an existing variable.
            if any(c.type in ("const", "let", "var") for c in node.children):
                left = node.child_by_field_name("left")
                if left is not None:
                    if left.type == "identifier":
                        defined.add(node_text(left))
                    elif left.type in ("object_pattern", "array_pattern"):
                        defined.update(
                            _ts_pattern_bindings(left, text_bytes))
        elif ntype == "catch_clause":
            # `catch ({message})` / `catch (e)`: the parameter is a
            # binding, not a use.
            param = node.child_by_field_name("parameter")
            if param is not None:
                if param.type == "identifier":
                    defined.add(node_text(param))
                elif param.type in ("object_pattern", "array_pattern"):
                    defined.update(
                        _ts_pattern_bindings(param, text_bytes))
        elif ntype == "call_expression":
            func_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            arg_count = None
            if args_node is not None:
                named = [c for c in args_node.children if c.is_named]
                arg_count = len(named)
            if func_node is not None:
                if func_node.type == "identifier":
                    name = node_text(func_node)
                    if name in _JS_KEYWORDS:
                        # ``await (await fetch(u))`` parses as a call
                        # to ``await``; a keyword is never a callee.
                        pass
                    elif name == "require" and args_node is not None:
                        for arg in args_node.children:
                            if arg.type == "string":
                                _record_js_import(
                                    table, file,
                                    node_text(arg).strip("\"'"),
                                    node.start_point[0] + 1,
                                )
                    if name not in _JS_KEYWORDS:
                        table.calls.setdefault(file, []).append(CallSite(
                            name=name, file=file,
                            line=node.start_point[0] + 1,
                            col=node.start_point[1], arg_count=arg_count,
                            is_attribute=False,
                            # Bound in an enclosing scope (parameter /
                            # local declaration / module declaration):
                            # the call resolves there, not to a
                            # same-named function in another file.
                            # Import bindings are not in any scope
                            # set, so imported calls stay checkable.
                            locally_bound=any(
                                name in scope for scope in scopes),
                        ))
                        if current_func is not None:
                            current_func.calls.append(name)
                elif func_node.type == "member_expression":
                    prop = func_node.child_by_field_name("property")
                    if prop is not None:
                        name = node_text(prop)
                        table.calls.setdefault(file, []).append(CallSite(
                            name=name, file=file,
                            line=node.start_point[0] + 1,
                            col=node.start_point[1], arg_count=arg_count,
                            is_attribute=True,
                        ))
                        if current_func is not None:
                            current_func.calls.append(name)
        elif ntype in ("arrow_function", "function_expression", "function",
                       "generator_function"):
            # A bare callback (e.g. arr.every(x => x(v))): its parameters
            # are defined names, even though the function itself has no
            # name and is not the value of a variable declarator. (The
            # declarator branch above handles named arrows; this branch
            # catches callbacks passed straight to another call.)
            defined.update(_ts_params(node, text_bytes)[0])
        elif ntype == "identifier":
            # A name being READ (not defined): a call callee, a value
            # passed to another function, a callback stored in a
            # variable, a default parameter value
            # (``function f(cb = helper)``), an object/array element,
            # a JSX component. Definition names are skipped via
            # _js_identifier_is_binding (parent type + field): the
            # name of a function, variable or parameter is a binding,
            # not a use — recording it would make every function look
            # used and R5 would never fire. But the VALUE next to a
            # binding (the right of ``cb = helper``, the value of
            # ``const alias = helper``) is a real use.
            if parent_type == "import_specifier":
                pass  # both the source name and its alias bind here
            elif parent_type == "export_specifier":
                # ``export {helper}`` / ``export {helper as h}``: the
                # name field is this module's own binding being
                # exported (a use + public surface, so R5 must not
                # call it dead); the alias is just the external name.
                name_node = parent.child_by_field_name("name")
                if name_node is not None and name_node.id == node.id:
                    _note_name_use(table, file, node_text(node))
                    _note_exported(table, file, node_text(node))
            elif not _js_identifier_is_binding(parent, node):
                _note_name_use(table, file, node_text(node))
        elif ntype == "shorthand_property_identifier":
            # `{detect}` in an object literal reads `detect`; in a
            # destructuring pattern (`const {detect} = x`) it binds
            # it instead, which is not a use.
            if parent_type == "object":
                _note_name_use(table, file, node_text(node))
        elif ntype == "property_identifier":
            # `obj.prop` reads `prop`; an object-literal key or a
            # method-definition name does not.
            if parent_type == "member_expression":
                _note_name_use(table, file, node_text(node))
        elif ntype == "import_statement":
            src = node.child_by_field_name("source")
            if src is not None:
                module = node_text(src).strip("\"'")
                names = _js_import_binding_names(node_text(node))
                _record_js_import(
                    table, file, module, node.start_point[0] + 1,
                    names=names,
                    source_names=_js_import_source_names(node_text(node)))
                defined.update(names)
        elif ntype == "export_statement":
            # Every name this statement exports is public surface:
            # ``export function f``, ``export const f = () => ...``,
            # ``export class C``, ``export {f}`` (the specifier branch
            # above) and ``export default f`` (the identifier branch
            # records the use). The old code only saw exported
            # function declarations, so an exported const arrow that
            # nothing inside the project called read as dead (R5).
            for child in node.children:
                if child.type in (
                    "function_declaration",
                    "generator_function_declaration",
                    "class_declaration",
                    "abstract_class_declaration",
                ):
                    name_node = child.child_by_field_name("name")
                    if name_node is not None:
                        _note_exported(table, file, node_text(name_node))
                elif child.type in ("lexical_declaration",
                                    "variable_declaration"):
                    for declarator in child.children:
                        if declarator.type != "variable_declarator":
                            continue
                        name_node = declarator.child_by_field_name("name")
                        if name_node is not None \
                                and name_node.type == "identifier":
                            _note_exported(
                                table, file, node_text(name_node))
            # Re-export from another module: ``export {x} from './m'``,
            # ``export type {x} from './m'``, ``export * from './m'``,
            # ``export * as ns from './m'`` (and the TS>=5
            # ``export type * from './m'``, which reaches here as a
            # plain star re-export — see parser.py). Record the
            # source module as a dependency so re-exports resolve in
            # the import graph; it binds no local name
            # (Import.is_reexport), so R3 shadowing logic skips it.
            src = node.child_by_field_name("source")
            if src is not None:
                source_names: list[str] = []
                for child in node.children:
                    if child.type == "export_clause":
                        for spec in child.children:
                            if spec.type != "export_specifier":
                                continue
                            name_node = spec.child_by_field_name("name")
                            if name_node is not None:
                                source_names.append(node_text(name_node))
                    elif child.type == "namespace_export":
                        for sub in child.children:
                            if sub.type == "identifier":
                                _note_exported(table, file, node_text(sub))
                _record_js_import(
                    table, file, node_text(src).strip("\"'"),
                    node.start_point[0] + 1,
                    source_names=source_names, is_reexport=True)
        elif ntype in ("string", "template_string"):
            # Template literals too: ``fetch(`https://host/v1/${id}`)``
            # consumes the same old API as the quoted form.
            raw = node_text(node).strip("\"'`")
            _scan_string_for_sql_and_api(
                raw, file, node.start_point[0] + 1, table
            )
        for child in node.children:
            walk(child, current_func, node, scopes)

    t0 = time.monotonic()
    # Module scope: top-level declarations (not import bindings —
    # see _js_scope_bindings), so a call to a module-local name is
    # locally_bound while a call to an imported function is not.
    module_scope = frozenset(
        # Build module bindings before following calls so traversal order does not create a false
        # unresolved reference.
        _js_scope_bindings(tree.root_node, text_bytes))
    # The context retains the owning Tree throughout this walk. Persist facts, never borrowed
    # native node handles.
    walk(tree.root_node, scopes=(module_scope,))

    # Guarded trailing parameters are optional by design (see
    # _js_param_uses_guarded): lower each definition's min_args to
    # the first position from which every parameter is optional —
    # by signature, by JSDoc (already in min_args), or by guarded
    # use. Pass-through uses (render passing artifact to a helper
    # that guards it) depend on the helper's effective min_args, so
    # iterate to a fixpoint; min_args only ever decreases.
    if js_func_nodes:
        by_name: dict[str, list[FunctionDef]] = {}
        for funcdef, _node in js_func_nodes:
            by_name.setdefault(funcdef.name, []).append(funcdef)
        effective = {id(fd): fd.min_args for fd, _n in js_func_nodes}

        # Called by walk, _collect_js_tree_sitter. Inputs: callee, position, local_names. Returns
        # bool.
        def pass_through_ok(callee: str, position: int,
                            local_names: set[str]) -> bool:
            if callee in local_names:
                return False  # shadowed: not the file-level function
            candidates = by_name.get(callee, [])
            return bool(candidates) and all(
                position >= effective[id(fd)] for fd in candidates)

        changed = True
        while changed:
            changed = False
            for funcdef, func_node in js_func_nodes:
                body = func_node.child_by_field_name("body")
                if body is None:
                    continue  # overload signature: no uses to judge
                positions = _js_param_positions(func_node, text_bytes)
                local_names = {
                    p["name"] for p in positions if p["name"]
                } | _js_scope_bindings(body, text_bytes)
                first_optional = len(positions)
                while first_optional > 0:
                    entry = positions[first_optional - 1]
                    if entry["rest"]:
                        first_optional -= 1
                        continue
                    if not entry["required"]:
                        first_optional -= 1
                        continue
                    pname = entry["name"]
                    if pname is None:
                        break  # destructured: cannot judge by name
                    # A use in a later parameter's default is
                    # unguarded (defaults run before the body).
                    default_uses = any(
                        other["default_node"] is not None
                        and not _js_param_uses_guarded(
                            other["default_node"], pname, text_bytes,
                            lambda c, pos: False)
                        for other in positions
                    )
                    if default_uses:
                        break
                    if _js_param_uses_guarded(
                            body, pname, text_bytes,
                            lambda c, pos, ln=local_names:
                                pass_through_ok(c, pos, ln)):
                        first_optional -= 1
                        continue
                    break
                new_min = min(funcdef.min_args, first_optional)
                if new_min < effective[id(funcdef)]:
                    effective[id(funcdef)] = new_min
                    changed = True
        for funcdef, _node in js_func_nodes:
            funcdef.min_args = effective[id(funcdef)]
    if profiler is not None:
        profiler.add("ast_processing", (time.monotonic() - t0) * 1000.0,
                     files=1)
    table.variables[file] = defined | _JS_GLOBALS


# Called by walk, visit. Inputs: node, text_bytes. Returns list[str].
def _ts_pattern_bindings(node, text_bytes: bytes) -> list[str]:
    """Names bound by a Tree-sitter destructuring pattern node.

    ``const {choices, isRequired} = flagValue`` binds ``choices`` and
    ``isRequired``; ``const {a: b, c = 1, ...rest} = obj`` binds ``b``,
    ``c`` and ``rest`` (the key ``a`` is NOT a binding); ``const
    [x, , y] = arr`` binds ``x`` and ``y``; nested patterns recurse.
    Without this, every destructured name looked undefined (false R1
    — meow's ``isRequired``) and every destructured parameter was
    missing from the definition (false R2 arg counts).
    """
    bindings: list[str] = []

    # Called by build, _ts_pattern_bindings. Inputs: n. Returns str.
    def text(n) -> str:
        return text_bytes[n.start_byte:n.end_byte].decode(
            "utf-8", errors="replace"
        )

    ntype = node.type
    if ntype == "identifier":
        bindings.append(text(node))
    elif ntype == "shorthand_property_identifier_pattern":
        bindings.append(text(node))
    elif ntype == "rest_pattern":
        for child in node.children:
            if child.is_named:
                bindings.extend(_ts_pattern_bindings(child, text_bytes))
    elif ntype == "object_assignment_pattern":
        # `{c = 1}`: the first named child is the bound name.
        for child in node.children:
            if child.is_named:
                bindings.extend(_ts_pattern_bindings(child, text_bytes))
                break
    elif ntype == "assignment_pattern":
        # `{a} = {}` / `[x] = []` as a parameter default: the left
        # side is the pattern; the right side is a value, not bindings.
        left = node.child_by_field_name("left")
        if left is not None:
            bindings.extend(_ts_pattern_bindings(left, text_bytes))
    elif ntype == "pair_pattern":
        # `{a: b}`: only the VALUE binds; the key is a property name.
        value = node.child_by_field_name("value")
        if value is not None:
            bindings.extend(_ts_pattern_bindings(value, text_bytes))
    elif ntype in ("object_pattern", "array_pattern"):
        for child in node.children:
            if child.is_named:
                bindings.extend(_ts_pattern_bindings(child, text_bytes))
    return bindings


# Called by _ts_params, _js_param_positions. Inputs: node, text_bytes. Returns str | None.
def _ts_param_name(node, text_bytes: bytes) -> str | None:
    """Name bound by one Tree-sitter parameter node.

    The ``pattern`` field holds the identifier in the TypeScript
    grammar, but in the plain JavaScript grammar a ``rest_pattern``
    (``...args``) has no ``pattern`` field — the identifier is its
    first named child. Both shapes are handled.
    """
    pat = node.child_by_field_name("pattern")
    if pat is not None:
        return text_bytes[pat.start_byte:pat.end_byte].decode(
            "utf-8", errors="replace"
        )
    for child in node.children:
        if child.is_named and child.type == "identifier":
            return text_bytes[child.start_byte:child.end_byte].decode(
                "utf-8", errors="replace"
            )
    return None


# Called by walk. Inputs: func_node, text_bytes. Returns tuple[list[str], int, bool, int].
def _ts_params(func_node, text_bytes: bytes) -> tuple[list[str], int, bool, int]:
    """Parameter names, required count, varargs flag and POSITIONAL
    count of a function node.

    ``text_bytes`` is the UTF-8 bytes of the file: Tree-sitter offsets
    are byte offsets (see _collect_js_tree_sitter). Optional
    parameters (``message?: string`` in TS), parameters with defaults
    (``b = 2``) and rest parameters (``...args``) are NOT required:
    the old version counted every parameter as required, so a call
    like ``assertPropertyKey(value)`` was flagged against a
    ``(value, message?)`` definition, and a ``(...strings)`` arrow was
    recorded with no parameters at all.

    The positional count is the number of positional parameters the
    function takes — each parameter counts once, however many names
    it binds: ``function f({a, b})`` binds ``a`` and ``b`` but takes
    ONE positional argument, so the count is 1 while ``params`` has
    two entries. R2/B3 compare call argument counts against this,
    not against len(params) (see FunctionDef.positional_count).
    """
    params_node = func_node.child_by_field_name("parameters")
    if params_node is None:
        # A bare single parameter has no parameters node at all:
        # `x => x(v)` — the identifier is a direct child of the
        # arrow function (see the tree dump in the callback-parameter
        # regression test).
        for child in func_node.children:
            if child.type == "identifier":
                return [text_bytes[child.start_byte:child.end_byte].decode(
                    "utf-8", errors="replace"
                )], 1, False, 1
        return [], 0, False, 0
    params: list[str] = []
    min_args = 0
    has_varargs = False
    positional_count = 0

    # Called by _ts_params. Inputs: node. Returns str.
    def ident_text(node) -> str:
        return text_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="replace"
        )

    if params_node.type == "identifier":
        # A bare single parameter with no parentheses: x => x(v).
        # The parameters field IS the identifier, not a parameters node.
        return [ident_text(params_node)], 1, False, 1

    for child in params_node.children:
        if child.type == "identifier":
            params.append(ident_text(child))
            min_args += 1
            positional_count += 1
        elif child.type in ("object_pattern", "array_pattern"):
            # Destructured parameter: `function f({a, b})` binds `a`
            # and `b` and counts as one required positional parameter.
            params.extend(_ts_pattern_bindings(child, text_bytes))
            min_args += 1
            positional_count += 1
        elif child.type == "required_parameter":
            pat = child.child_by_field_name("pattern")
            if pat is not None and pat.type in ("object_pattern", "array_pattern"):
                params.extend(_ts_pattern_bindings(pat, text_bytes))
                min_args += 1
            else:
                name = _ts_param_name(child, text_bytes)
                if name is not None:
                    params.append(name)
                    min_args += 1
            positional_count += 1
        elif child.type in ("optional_parameter", "assignment_pattern"):
            pat = child.child_by_field_name("pattern")
            if pat is not None and pat.type in ("object_pattern", "array_pattern"):
                # Defaulted destructuring: `function f({a} = {})`.
                params.extend(_ts_pattern_bindings(pat, text_bytes))
            else:
                name = _ts_param_name(child, text_bytes)
                if name is not None:
                    params.append(name)
            positional_count += 1
        elif child.type == "rest_pattern":
            has_varargs = True
            name = _ts_param_name(child, text_bytes)
            if name is not None:
                params.append(name)
            positional_count += 1
    return params, min_args, has_varargs, positional_count


# ---------------------------------------------------------------------------
# Declared dependencies — dependency manifests (B4)
# ---------------------------------------------------------------------------
#
# B4 used to flag every import that was neither stdlib, nor a project
# file, nor installed in the scanner's own environment. That made a
# project's declared third-party dependencies look like missing
# modules (81 false findings in the 2026-12-12 audit: werkzeug /
# blinker / celery declared in pyproject.toml, chardet / trio /
# trustme in requirements.txt, zstandard in optional-dependencies).
# The manifests are now parsed into the table: an import satisfied
# by a declared package is installed by the project's own setup and
# is not missing. Manifests are collected from the discovered file
# list AND by a bounded walk of the root, because discovery only
# lists exact manifest names (requirements.txt / pyproject.toml) —
# requirements-dev.txt, requirements/base.txt and nested example
# manifests must count too. Vendored trees are excluded: a vendored
# package's manifest does not declare anything for this project.

_MANIFEST_NAMES = {
    "pyproject.toml", "Pipfile", "Pipfile.lock", "uv.lock",
    "poetry.lock", "setup.cfg", "setup.py",
}
_MANIFEST_PRUNE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".eggs",
    "vendor", "vendors", "third_party", "third-party", ".idea",
}


# Called by _requirement_name, _parse_pipfile_text. Inputs: name. Returns str.
def _normalize_package_name(name: str) -> str:
    """PEP 503 normalisation: lower-case, runs of -_. become -."""
    return re.sub(r"[-_.]+", "-", name).lower()


# Called by _names_from_specs, _parse_setup_py_text. Inputs: spec. Returns str | None.
def _requirement_name(spec: str) -> str | None:
    """Package name from one requirement spec, or None.

    ``werkzeug>=3.1``, ``celery[redis]==5.2.7``, ``name @ https://…``
    and ``name; python_version < "3.12"`` all yield the name.
    Editable / path / URL specs without an ``#egg=`` fragment name
    no package and yield None.
    """
    spec = spec.strip().strip(",")
    if not spec or spec.startswith((".", "/", "-")):
        return None
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", spec)
    if egg:
        return _normalize_package_name(egg.group(1))
    if "://" in spec or spec.startswith(("git+", "hg+", "svn+", "bzr+")):
        return None
    match = re.match(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", spec)
    if not match:
        return None
    return _normalize_package_name(match.group(0))


# Called by walk, _discover_manifests. Inputs: rel. Returns bool.
def _is_manifest_rel(rel: str) -> bool:
    path = Path(rel)
    if any(part in _MANIFEST_PRUNE_DIRS for part in path.parts[:-1]):
        return False
    name = path.name
    if name in _MANIFEST_NAMES:
        return True
    if (name.startswith(("requirements", "constraints"))
            and name.endswith(".txt")):
        return True
    # requirements/base.txt, requirements/dev.txt, ...
    return path.parent.name == "requirements" and name.endswith(".txt")


# Called by _collect_declared_dependencies. Inputs: root, listed. Returns list[str].
def _discover_manifests(root: Path, listed: list[str]) -> list[str]:
    """Manifest paths (relative POSIX) from the file list + a walk."""
    found = {Path(f).as_posix() for f in listed if _is_manifest_rel(f)}
    if root.is_dir():
        # Traverse child records within the enclosing collector, preserving its scope and
        # accumulated evidence.
        # Called by cond_ok, __init__. Inputs: directory, depth. Returns None.
        def walk(directory: Path, depth: int) -> None:
            if depth > 8 or len(found) > 500:
                return
            try:
                entries = sorted(os.scandir(directory),
                                 key=lambda e: e.name)
            except OSError:
                return
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in _MANIFEST_PRUNE_DIRS:
                            walk(Path(entry.path), depth + 1)
                    elif entry.is_file(follow_symlinks=False):
                        rel = Path(entry.path).relative_to(root).as_posix()
                        if _is_manifest_rel(rel):
                            found.add(rel)
                except OSError:
                    continue
        walk(root, 0)
    return sorted(found)


# Called by _collect_declared_dependencies. Inputs: text. Returns tuple[set[str], list[str]].
def _parse_requirements_text(text: str) -> tuple[set[str], list[str]]:
    """(declared names, -r/-c include paths) from a requirements file."""
    names: set[str] = set()
    includes: list[str] = []
    # Join backslash continuations (hash-pinned files wrap lines).
    text = re.sub(r"\\\n\s*", " ", text)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        include = re.match(
            r"(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)", line)
        if include:
            includes.append(include.group(1))
            continue
        if line.startswith("-"):
            # -e <path-or-url>, --index-url ..., --hash=... : only an
            # #egg= fragment names a package here.
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", line)
            if egg:
                names.add(_normalize_package_name(egg.group(1)))
            continue
        name = _requirement_name(line)
        if name:
            names.add(name)
    return names, includes


# Called by _parse_pipfile_text, _parse_lockfile_text. Inputs: text.
def _toml_loads(text: str):
    """Parsed TOML dict, or None when no TOML parser is available."""
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError:
            return None
    try:
        return tomllib.loads(text)
    except Exception:
        return None


# Called by _parse_pyproject_text. Inputs: specs. Returns set[str].
def _names_from_specs(specs) -> set[str]:
    names: set[str] = set()
    if isinstance(specs, (list, tuple)):
        for spec in specs:
            if isinstance(spec, str):
                name = _requirement_name(spec)
                if name:
                    names.add(name)
    return names


# Called by _collect_declared_dependencies. Inputs: text. Returns set[str].
def _parse_pyproject_text(text: str) -> set[str]:
    """Declared names from pyproject.toml (PEP 621 + poetry/uv/pdm)."""
    data = _toml_loads(text)
    if data is None:
        # No TOML parser: dependency arrays only — quoted requirement
        # specs inside a ``dependencies = [...]`` block.
        names: set[str] = set()
        for block in re.finditer(
                r"dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL):
            for spec in re.findall(r"""["']([^"']+)["']""", block.group(1)):
                name = _requirement_name(spec)
                if name:
                    names.add(name)
        return names
    names = set()
    project = data.get("project") or {}
    if isinstance(project.get("name"), str):
        # The project itself: examples importing the package by name
        # are importing something the project provides.
        names.add(_normalize_package_name(project["name"]))
    names |= _names_from_specs(project.get("dependencies"))
    optional = project.get("optional-dependencies") or {}
    if isinstance(optional, dict):
        for specs in optional.values():
            names |= _names_from_specs(specs)
    groups = data.get("dependency-groups") or {}
    if isinstance(groups, dict):
        for specs in groups.values():
            names |= _names_from_specs(specs)
    build = data.get("build-system") or {}
    names |= _names_from_specs(build.get("requires"))
    tool = data.get("tool") or {}
    poetry = tool.get("poetry") or {}
    for section in (poetry.get("dependencies"),
                    poetry.get("dev-dependencies")):
        if isinstance(section, dict):
            names |= {_normalize_package_name(k) for k in section
                      if k.lower() != "python"}
    poetry_groups = poetry.get("group") or {}
    if isinstance(poetry_groups, dict):
        for group in poetry_groups.values():
            section = (group or {}).get("dependencies")
            if isinstance(section, dict):
                names |= {_normalize_package_name(k) for k in section
                          if k.lower() != "python"}
    uv = tool.get("uv") or {}
    names |= _names_from_specs(uv.get("dev-dependencies"))
    pdm = tool.get("pdm") or {}
    pdm_dev = pdm.get("dev-dependencies") or {}
    if isinstance(pdm_dev, dict):
        for specs in pdm_dev.values():
            names |= _names_from_specs(specs)
    return names


# Called by _collect_declared_dependencies. Inputs: name, text. Returns set[str].
def _parse_lockfile_text(name: str, text: str) -> set[str]:
    """Resolved package names from uv.lock / poetry.lock /
    Pipfile.lock — the full resolved set, transitive deps included."""
    if name == "Pipfile.lock":
        try:
            data = json.loads(text)
        except ValueError:
            return set()
        names: set[str] = set()
        for section in ("default", "develop"):
            entries = data.get(section)
            if isinstance(entries, dict):
                names |= {_normalize_package_name(k) for k in entries}
        return names
    data = _toml_loads(text)
    if data is not None:
        names = set()
        for package in data.get("package") or []:
            if isinstance(package, dict) \
                    and isinstance(package.get("name"), str):
                names.add(_normalize_package_name(package["name"]))
        return names
    return {_normalize_package_name(m.group(1)) for m in re.finditer(
        r"^name\s*=\s*\"([^\"]+)\"", text, re.MULTILINE)}


# Interpret pipfile text for the enclosing analysis pass.
# Called by _collect_declared_dependencies. Inputs: text. Returns set[str].
def _parse_pipfile_text(text: str) -> set[str]:
    data = _toml_loads(text)
    if data is None:
        return set()
    names: set[str] = set()
    for section in ("packages", "dev-packages"):
        entries = data.get(section)
        if isinstance(entries, dict):
            names |= {_normalize_package_name(k) for k in entries}
    return names


# Interpret setup cfg text for the enclosing analysis pass.
# Called by _collect_declared_dependencies. Inputs: text. Returns set[str].
def _parse_setup_cfg_text(text: str) -> set[str]:
    import configparser

    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return set()
    names: set[str] = set()
    for section, option in (("options", "install_requires"),
                            ("options.extras_require", None)):
        if not parser.has_section(section):
            continue
        values = [parser.get(section, option)] if option else [
            value for _key, value in parser.items(section)]
        for value in values:
            for line in value.splitlines():
                name = _requirement_name(line)
                if name:
                    names.add(name)
    metadata_name = parser.get("metadata", "name", fallback=None)
    if metadata_name:
        names.add(_normalize_package_name(metadata_name.strip()))
    return names


# Called by _collect_declared_dependencies. Inputs: text. Returns set[str].
def _parse_setup_py_text(text: str) -> set[str]:
    """Requirement specs inside install_requires / extras_require
    literals in setup.py. The file is read, never executed."""
    names: set[str] = set()
    for block in re.finditer(
            r"(?:install_requires|extras_require|tests_require)\s*=\s*"
            r"(\[.*?\]|\{.*?\})", text, re.DOTALL):
        for spec in re.findall(r"""["']([^"']+)["']""", block.group(1)):
            name = _requirement_name(spec)
            if name:
                names.add(name)
    return names


# Called by build. Inputs: table, root, listed. Returns None.
def _collect_declared_dependencies(table: SymbolTable, root: Path,
                                   listed: list[str]) -> None:
    """Parse every dependency manifest under *root* into the table.

    Fills ``declared_dependencies_by_file`` (the union is rebuilt by
    ``rebuild_derived``). Requirements ``-r`` includes are followed
    (bounded, cycle-safe, never escaping the root).
    """
    queue = _discover_manifests(root, listed)
    seen: set[str] = set()
    while queue and len(seen) <= 500:
        rel = queue.pop(0)
        if rel in seen:
            continue
        seen.add(rel)
        try:
            path = root / rel
            if path.stat().st_size > 32 * 1024 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name = Path(rel).name
        if name == "pyproject.toml":
            declared = _parse_pyproject_text(text)
        elif name in ("uv.lock", "poetry.lock", "Pipfile.lock"):
            declared = _parse_lockfile_text(name, text)
        elif name == "Pipfile":
            declared = _parse_pipfile_text(text)
        elif name == "setup.cfg":
            declared = _parse_setup_cfg_text(text)
        elif name == "setup.py":
            declared = _parse_setup_py_text(text)
        else:  # requirements*.txt and anything they include
            declared, includes = _parse_requirements_text(text)
            for include in includes:
                target = (Path(rel).parent / include).as_posix()
                # Normalise ./ and ../ without leaving the root.
                parts: list[str] = []
                escaped = False
                for part in target.split("/"):
                    if part in ("", "."):
                        continue
                    if part == "..":
                        if parts:
                            parts.pop()
                        else:
                            escaped = True
                    else:
                        parts.append(part)
                if not escaped and parts:
                    queue.append("/".join(parts))
        if declared:
            table.declared_dependencies_by_file[rel] = declared


# Import name -> package(s) that provide it, where they differ.
# The mechanism is general (normalised-name match first); this map
# covers the well-known mismatches a name match cannot see.
_IMPORT_PACKAGE_ALIASES: dict[str, set[str]] = {
    "PIL": {"pillow"}, "yaml": {"pyyaml"}, "bs4": {"beautifulsoup4"},
    "sklearn": {"scikit-learn"}, "cv2": {
        "opencv-python", "opencv-python-headless",
        "opencv-contrib-python"},
    "Crypto": {"pycryptodome", "pycrypto"},
    "Cryptodome": {"pycryptodomex"}, "dateutil": {"python-dateutil"},
    "attr": {"attrs"}, "dotenv": {"python-dotenv"}, "jwt": {"pyjwt"},
    "magic": {"python-magic"}, "serial": {"pyserial"},
    "usb": {"pyusb"}, "OpenGL": {"pyopengl"}, "gi": {"pygobject"},
    "cairo": {"pycairo"}, "wx": {"wxpython"},
    "slugify": {"python-slugify"},
    "Levenshtein": {"python-levenshtein", "levenshtein"},
    "MySQLdb": {"mysqlclient"},
    "psycopg2": {"psycopg2", "psycopg2-binary"},
    "fitz": {"pymupdf"}, "docx": {"python-docx"},
    "pptx": {"python-pptx"}, "telegram": {"python-telegram-bot"},
    "discord": {"discord-py"}, "github": {"pygithub"},
    "gitlab": {"python-gitlab"}, "jose": {"python-jose"},
    "nacl": {"pynacl"}, "OpenSSL": {"pyopenssl"},
    "ldap": {"python-ldap"}, "snappy": {"python-snappy"},
    "bson": {"pymongo"}, "gridfs": {"pymongo"}, "dns": {"dnspython"},
    "whois": {"python-whois"}, "socks": {"pysocks"},
    "pkg_resources": {"setuptools"}, "google": {"protobuf"},
    "mpl_toolkits": {"matplotlib"}, "skimage": {"scikit-image"},
    "imageio": {"imageio"}, "win32api": {"pywin32"},
    "win32con": {"pywin32"}, "pythoncom": {"pywin32"},
    "pywintypes": {"pywin32"}, "et_xmlfile": {"et-xmlfile"},
    "flask_cors": {"flask-cors"}, "rest_framework": {
        "djangorestframework"},
    # argon2-cffi provides the ``argon2`` top-level package
    # (round 4: declared argon2-cffi, ``from argon2 import
    # PasswordHasher`` flagged missing). B4 checks the top
    # level only, so submodule imports (argon2.exceptions)
    # resolve through this same entry.
    "argon2": {"argon2-cffi"},
}

# Namespace-package roots: a declared ``google-cloud-storage`` /
# ``azure-identity`` / ``zope.interface`` provides the ``google`` /
# ``azure`` / ``zope`` top-level import.
_NAMESPACE_ROOTS = {
    "google", "azure", "zope", "repoze", "backports", "jaraco",
    "sphinxcontrib", "ruamel",
}

# Well-known transitive dependencies, used only when no lockfile
# resolved the full set: declaring the parent installs these, so
# importing one is not a missing module (sniffio via anyio was an
# audited false B4). Lockfiles, when present, are exact and make
# this map redundant.
_KNOWN_TRANSITIVE_DEPS: dict[str, set[str]] = {
    "anyio": {"sniffio", "idna", "typing-extensions"},
    "trio": {"sniffio", "attrs", "outcome", "sortedcontainers", "idna"},
    "flask": {"werkzeug", "jinja2", "itsdangerous", "click",
              "blinker", "markupsafe"},
    "django": {"asgiref", "sqlparse"},
    "requests": {"urllib3", "certifi", "charset-normalizer", "idna"},
    "httpx": {"anyio", "certifi", "httpcore", "idna"},
    "httpcore": {"certifi", "h11"},
    "celery": {"kombu", "billiard", "vine", "click",
               "python-dateutil", "tzdata"},
    "kombu": {"amqp", "vine", "tzdata"},
    "pytest": {"iniconfig", "packaging", "pluggy", "pygments"},
    "fastapi": {"starlette", "pydantic", "typing-extensions"},
    "starlette": {"anyio"},
    "pydantic": {"annotated-types", "pydantic-core",
                 "typing-extensions"},
    "sqlalchemy": {"greenlet", "typing-extensions"},
    "pandas": {"numpy", "python-dateutil", "pytz", "tzdata"},
    "scikit-learn": {"numpy", "scipy", "joblib", "threadpoolctl"},
    "matplotlib": {"numpy", "pillow", "pyparsing", "python-dateutil",
                   "fonttools", "cycler", "contourpy", "kiwisolver",
                   "packaging"},
    "beautifulsoup4": {"soupsieve"},
    "uvicorn": {"click", "h11"},
    "cryptography": {"cffi"},
    "paramiko": {"cryptography", "bcrypt", "pynacl"},
    "boto3": {"botocore", "s3transfer"},
    "botocore": {"urllib3", "python-dateutil", "jmespath"},
    "aiohttp": {"aiohappyeyeballs", "aiosignal", "attrs",
                "frozenlist", "multidict", "propcache", "yarl"},
    "yarl": {"idna", "multidict", "propcache"},
    "gunicorn": {"packaging"},
    "jinja2": {"markupsafe"},
    "werkzeug": {"markupsafe"},
    "click": set(),
    "scrapy": {"twisted", "cssselect", "parsel", "w3lib", "cryptography"},
    "twisted": {"attrs", "automat", "constantly", "hyperlink",
                "incremental", "typing-extensions", "zope-interface"},
}


def declared_import_names(declared: set[str]) -> set[str]:
    """Normalised top-level import names satisfied by *declared*.

    Expands the declared package set with well-known transitive
    dependencies, then maps each package to the import name(s) it
    provides (its own normalised name, alias-map entries, and
    namespace roots). B4 checks an import's normalised top level
    against this set.
    """
    expanded = set(declared)
    frontier = set(declared)
    for _ in range(3):
        nxt: set[str] = set()
        for package in frontier:
            nxt |= _KNOWN_TRANSITIVE_DEPS.get(package, set())
        nxt -= expanded
        if not nxt:
            break
        expanded |= nxt
        frontier = nxt
    names = set(expanded)
    for import_name, packages in _IMPORT_PACKAGE_ALIASES.items():
        if packages & expanded:
            names.add(_normalize_package_name(import_name))
    for package in expanded:
        for root_name in _NAMESPACE_ROOTS:
            if package.startswith(root_name + "-"):
                names.add(root_name)
    return names


# ---------------------------------------------------------------------------
# Config keys and DB tables
# ---------------------------------------------------------------------------


# Called by build. Inputs: table, root, files, texts. Returns None.
def _collect_config_and_tables(table: SymbolTable, root: Path, files: list[str],
                               texts: dict[str, str | None] | None = None):
    """Collect config keys (config.json) and DB tables (*.sql).

    With *texts* given (the shared scan context, Phase 5) the texts
    come from the context instead of being re-read from disk;
    otherwise each file is read here, as before.
    """
    # Called by _collect_config_and_tables. Inputs: rel. Returns str | None.
    def _text(rel: str) -> str | None:
        if texts is not None:
            return texts.get(rel)
        try:
            return (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    for rel in files:
        if Path(rel).name == "config.json":
            table.has_config = True
            text = _text(rel)
            if text is None:
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if isinstance(data, dict):
                keys = {str(k) for k in data.keys()}
                table.config_keys.update(keys)
                # Per-file attribution (Phase 4): the cache persists
                # per-file records, so the keys must be recoverable
                # from the record of this file alone.
                table.config_keys_by_file[rel] = keys
    for rel in files:
        if Path(rel).suffix.lower() == ".sql":
            table.has_schema = True
            text = _text(rel)
            if text is None:
                continue
            tables = {match.group(2)
                      for match in _CREATE_TABLE_RE.finditer(text)}
            table.db_tables.update(tables)
            table.db_tables_by_file[rel] = tables


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


# Read the source evidence used by this analysis pass, keeping decoding policy local.
# Called by build. Inputs: root, rel. Returns str | None.
def _read_text(root: Path, rel: str) -> str | None:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# Called by scanner.scan and server._build_semantic. Inputs: root, files, all_files, profiler,
# context. Returns SymbolTable.
def build(root: str | Path, files, all_files=None, profiler=None,
          context=None) -> SymbolTable:
    """Build the whole-project symbol table for *files* under *root*.

    *files* are paths relative to *root* (as returned by
    :func:`codescope.input.discover_files`). Every file is collected
    first; only then do the rules check against the finished table.
    *all_files* (optional) is the same listing with vendored files
    included; it is stored as ``table.all_files`` for B4's module-
    existence check only — no rule collects definitions from it.
    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    accumulates ``file_reading``, ``python_parsing``,
    ``tree_sitter_parsing`` and ``ast_processing`` buckets, plus a
    ``config_tables`` bucket for the config/SQL pass. Passing no
    profiler changes nothing about the table.
    *context* (optional :class:`codescope.scan_context.ScanContext`,
    Phase 5) is the shared single-pass parse context: when given,
    each file's text and parse tree come from the context — the file
    is NOT re-read and NOT re-parsed here. Without it, every file is
    read and parsed here, exactly as before.
    """
    root = Path(root)
    rel_files = [Path(f).as_posix() for f in files]
    table = SymbolTable(
        files=rel_files,
        all_files=[Path(f).as_posix() for f in all_files]
        if all_files is not None else list(rel_files),
    )

    local_stems = {
        Path(f).stem for f in rel_files if Path(f).suffix.lower() == ".py"
    }
    local_packages = {
        Path(f).parent.as_posix() for f in rel_files
        if Path(f).name == "__init__.py"
    }
    local_packages |= {
        Path(f).stem for f in rel_files if Path(f).suffix.lower() == ".py"
    }

    for rel in rel_files:
        if context is not None:
            text = context.text(rel)
            if text is None:
                table.variables.setdefault(rel, set())
                continue
            suffix = Path(rel).suffix.lower()
            if suffix == ".py":
                tree = context.tree(rel)
                if tree is not None:
                    _collect_python_tree(table, rel, tree, profiler=profiler)
            elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
                if parser_mod.tree_sitter_available():
                    tree = context.tree(rel)
                    if tree is not None:
                        _collect_js_tree_sitter(
                            table, rel, text, profiler=profiler, tree=tree)
                    else:
                        # Parse failed (or Tree-sitter gave no tree):
                        # the regex fallback, as before.
                        _collect_js_regex(table, rel, text, profiler=profiler)
                        table.js_fallback_files.append(rel)
                else:
                    _collect_js_regex(table, rel, text, profiler=profiler)
                    table.js_fallback_files.append(rel)
            continue
        t0 = time.monotonic()
        text = _read_text(root, rel)
        if profiler is not None:
            profiler.add("file_reading", (time.monotonic() - t0) * 1000.0,
                         files=1,
                         n_bytes=len(text.encode("utf-8", errors="replace"))
                         if text is not None else 0)
        if text is None:
            table.variables.setdefault(rel, set())
            continue
        suffix = Path(rel).suffix.lower()
        if suffix == ".py":
            _collect_python(table, rel, text, profiler=profiler)
        elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
            if parser_mod.tree_sitter_available():
                _collect_js_tree_sitter(table, rel, text, profiler=profiler)
            else:
                _collect_js_regex(table, rel, text, profiler=profiler)
                table.js_fallback_files.append(rel)
        elif suffix == ".json":
            pass  # handled by _collect_config_and_tables
        elif suffix == ".sql":
            pass  # handled by _collect_config_and_tables

    if profiler is None:
        _collect_config_and_tables(
            table, root, rel_files,
            texts={rel: context.text(rel) for rel in rel_files
                   if Path(rel).suffix.lower() in {".json", ".sql"}}
            if context is not None else None)
    else:
        t0 = time.monotonic()
        _collect_config_and_tables(
            table, root, rel_files,
            texts={rel: context.text(rel) for rel in rel_files
                   if Path(rel).suffix.lower() in {".json", ".sql"}}
            if context is not None else None)
        profiler.add("config_tables", (time.monotonic() - t0) * 1000.0,
                     files=len(rel_files))

    # Declared dependencies from every manifest in the project
    # (B4): parsed from disk on every build — manifests are few,
    # and an incremental build (changed files only) must still see
    # the whole project's declarations.
    _collect_declared_dependencies(
        table, root, rel_files + list(table.all_files))

    # Resolve is_local for every recorded import now that all files known.
    for rel, imports in table.imports.items():
        for imp in imports:
            # A relative import always points inside the project — the
            # collector stores the module without leading dots and the
            # level separately, so ``from . import submodule`` (empty
            # module, level 1) must count as local too.
            if imp.module.startswith(".") or imp.level > 0:
                imp.is_local = True
            elif imp.is_local:
                continue
            else:
                imp.is_local = _is_local_module(
                    imp.module, local_stems, local_packages
                )
    # Derived sets + reverse indexes (Phase 6): the collectors fill
    # the per-file maps; this rebuilds the global unions and the
    # reverse-dependency indexes from them.
    table.rebuild_derived()
    return table


__all__ = [
    "FunctionDef",
    "Import",
    "CallSite",
    "ConfigUse",
    "SqlUse",
    "ApiUse",
    "SymbolTable",
    "ImportResolver",
    "resolve_local_import",
    "js_local_target",
    "resolved_local_target",
    "declared_import_names",
    "JS_GLOBALS",
    "JS_KEYWORDS",
    "build",
]
