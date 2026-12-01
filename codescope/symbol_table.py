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
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import parser as parser_mod

# ---------------------------------------------------------------------------
# Data records (see DESIGN.md for the contract)
# ---------------------------------------------------------------------------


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


@dataclass
class ConfigUse:
    """One config["KEY"] / config.KEY use in code."""

    key: str
    file: str
    line: int


@dataclass
class SqlUse:
    """One SQL string in code that names a table."""

    table: str
    file: str
    line: int
    statement: str = ""  # SELECT / INSERT / UPDATE / DELETE


@dataclass
class ApiUse:
    """One string literal that looks like an old-API (v1) URL."""

    url: str
    file: str
    line: int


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
    has_schema: bool = False  # True when a *.sql / migration file exists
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
            "js_fallback": rel in self.js_fallback_files,
        }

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
        self.has_schema = any(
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


def _dataclass_dict(obj) -> dict:
    """``dataclasses.asdict`` for one record (plain JSON-able dict)."""
    from dataclasses import asdict

    return asdict(obj)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_SQL_RE = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;]*?"
    r"\bFROM\s+\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?",
    re.IGNORECASE | re.DOTALL,
)
_SQL_UPDATE_RE = re.compile(
    r"\bUPDATE\s+\"?`?\[?([A-Za-z_][\w$]*)", re.IGNORECASE
)
_SQL_INSERT_RE = re.compile(
    r"\bINSERT\s+INTO\s+\"?`?\[?([A-Za-z_][\w$]*)", re.IGNORECASE
)
_API_V1_RE = re.compile(r"/v1(/|$)")
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?\.)?"
    r"\"?`?\[?([A-Za-z_][\w$]*)\"?`?\]?",
    re.IGNORECASE,
)


def _note_name_use(table: SymbolTable, file: str, name: str) -> None:
    """Record a name load globally AND per file (Phase 6 records)."""
    table.name_uses.add(name)
    table.name_uses_by_file.setdefault(file, set()).add(name)


def _note_exported(table: SymbolTable, file: str, name: str) -> None:
    """Record a JS export globally AND per file (Phase 6 records)."""
    table.exported_functions.add(name)
    table.exported_by_file.setdefault(file, set()).add(name)


def _scan_string_for_sql_and_api(text_value: str, file: str, line: int, table: SymbolTable):
    """Record SQL-table and old-API uses found inside one string literal."""
    for match in _SQL_RE.finditer(text_value):
        statement = match.group(1).split()[0].upper()
        table.sql_uses.append(
            SqlUse(table=match.group(2), file=file, line=line, statement=statement)
        )
    for match in _SQL_UPDATE_RE.finditer(text_value):
        if "UPDATE" in text_value.upper():
            table.sql_uses.append(
                SqlUse(table=match.group(1), file=file, line=line, statement="UPDATE")
            )
    for match in _SQL_INSERT_RE.finditer(text_value):
        table.sql_uses.append(
            SqlUse(table=match.group(1), file=file, line=line, statement="INSERT")
        )
    if _API_V1_RE.search(text_value) and (
        "http" in text_value or text_value.startswith("/")
    ):
        table.api_uses.append(ApiUse(url=text_value, file=file, line=line))


def _is_local_module(module: str, local_stems: set[str], local_packages: set[str]) -> bool:
    """True if *module*'s top level is a file/package of this project."""
    if not module:
        return False
    top = module.split(".")[0]
    return top in local_stems or top in local_packages


def _is_python_file(rel: str) -> bool:
    return Path(rel).suffix.lower() == ".py"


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

    def __init__(self, files):
        self.files = [Path(f).as_posix() for f in files]
        self.file_set = set(self.files)
        self._suffix: dict[str, str] = {}
        for f in self.files:
            parts = f.split("/")
            for i in range(len(parts)):
                self._suffix.setdefault("/".join(parts[i:]), f)

    def lookup(self, cand: str) -> str | None:
        """File whose path is *cand* or ends with ``'/' + cand``.

        Exact matches win (the old code checked ``cand in files``
        before the suffix loop); otherwise the first file in list
        order with that suffix.
        """
        if cand in self.file_set:
            return cand
        return self._suffix.get(cand)

    def lookup_exact(self, cand: str) -> str | None:
        """File whose path is exactly *cand*, or None."""
        return cand if cand in self.file_set else None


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


def js_local_target(importer_file: str, module: str,
                    files: list[str]) -> str | None:
    """Resolve a JS/TS relative import to the file it points at, or None."""
    if not module.startswith("."):
        return None
    base = Path(importer_file).parent
    stem = (base / module).as_posix()
    file_set = set(files)
    for cand in (
        stem,  # module already has an extension, e.g. './utils.js'
        f"{stem}.js", f"{stem}.jsx", f"{stem}.ts", f"{stem}.tsx",
        f"{stem}/index.js", f"{stem}/index.ts",
        f"{stem}.d.ts",
    ):
        if cand in file_set:
            return cand
    return None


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


class _PythonCollector(ast.NodeVisitor):
    """Walk one Python file and fill the shared SymbolTable."""

    def __init__(self, table: SymbolTable, file: str):
        self.table = table
        self.file = file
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

    def _is_guarded(self) -> bool:
        return self._guard_depth > 0

    # -- bookkeeping ------------------------------------------------------
    def _define(self, name: str):
        self._defined.add(name)
        if self._local_stack:
            self._local_stack[-1].add(name)

    def _is_locally_bound(self, name: str) -> bool:
        return any(name in scope for scope in self._local_stack)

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
    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        self._define(node.name)
        args = node.args
        params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        defaults = len(args.defaults)
        required_positional = max(0, len(args.posonlyargs + args.args) - defaults)
        has_varargs = args.vararg is not None or args.kwarg is not None
        funcdef = FunctionDef(
            name=node.name,
            file=self.file,
            line=node.lineno,
            params=params,
            calls=[],
            has_varargs=has_varargs,
            min_args=required_positional,
            positional_count=len(args.posonlyargs + args.args),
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

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self.visit(node.value)
        for name in _target_names(node.target):
            self._define(name)

    def visit_AugAssign(self, node: ast.AugAssign):
        self.visit(node.value)
        for name in _target_names(node.target):
            self._define(name)

    def visit_NamedExpr(self, node: ast.NamedExpr):
        self.visit(node.value)
        self._define(node.target.id)

    def visit_For(self, node: ast.For | ast.AsyncFor):
        self.visit(node.iter)
        for name in _target_names(node.target):
            self._define(name)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With | ast.AsyncWith):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _target_names(item.optional_vars):
                    self._define(name)
        for stmt in node.body:
            self.visit(stmt)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.name:
            self._define(node.name)
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension):
        self.visit(node.iter)
        for name in _target_names(node.target):
            self._define(name)
        for cond in node.ifs:
            self.visit(cond)

    # -- calls, config, SQL, API strings -----------------------------------
    def visit_Name(self, node: ast.Name):
        # A name that is LOADED anywhere is used there — including when
        # it is passed as a callback, stored in a dict, or assigned to
        # a variable instead of being called directly (R5). Store
        # targets are bindings, not uses, and are not recorded.
        if isinstance(node.ctx, ast.Load):
            self.table.name_uses.add(node.id)
            self.table.name_uses_by_file.setdefault(
                self.file, set()).add(node.id)

    def visit_Call(self, node: ast.Call):
        self._record_call(node)
        self.generic_visit(node)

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

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str):
            _scan_string_for_sql_and_api(node.value, self.file, node.lineno, self.table)

    def finish(self):
        self.table.variables[self.file] = self._defined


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
    collector = _PythonCollector(table, file)
    collector.visit(tree)
    collector.finish()
    if profiler is not None:
        profiler.add("ast_processing", (time.monotonic() - t0) * 1000.0,
                     files=1)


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

_JS_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "function",
    "typeof", "new", "delete", "void", "in", "of", "else", "do", "try",
    "finally", "throw", "await", "yield", "class", "extends", "super",
}

_JS_GLOBALS = {
    "console", "document", "window", "fetch", "setTimeout", "setInterval",
    "clearTimeout", "clearInterval", "require", "module", "exports",
    "process", "Buffer", "JSON", "Math", "Object", "Array", "String",
    "Number", "Boolean", "Promise", "Symbol", "Map", "Set", "Date",
    "RegExp", "Error", "parseInt", "parseFloat", "isNaN", "isFinite",
    "alert", "localStorage", "sessionStorage", "navigator", "location",
    "history", "globalThis", "__dirname", "__filename",
    "structuredClone",
}

# Parent node types under which a JS `identifier` is a DEFINITION
# (binding) rather than a use — see the identifier branch of the
# Tree-sitter walk in _collect_js_tree_sitter. Recording a definition
# name as a use would make every function look used (R5 never fires).
_JS_DEF_PARENT_TYPES = {
    "function_declaration", "variable_declarator", "formal_parameters",
    "parameters", "required_parameter", "optional_parameter",
    "rest_pattern", "assignment_pattern", "import_specifier",
    "export_specifier", "class_declaration", "object_pattern",
    "array_pattern",
}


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
    for match in re.finditer(r"\bfunction\s*\*?\s+([A-Za-z_$][\w$]*)\s*\(", text):
        name = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        params, after_paren = _add_js_function(
            table, file, name, line, text, match.end())
        # A TypeScript overload signature has no body: after the
        # parameter list (and return-type annotation) comes ``;``,
        # not ``{``.
        is_overload = _js_signature_has_no_body(text, after_paren)
        table.functions[name][-1].is_overload = is_overload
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
        # Skip "function name(" — that is a definition, not a call.
        before = text[max(0, start - 12):start]
        if re.search(r"\bfunction\s*$", before):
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
    _collect_js_imports_and_strings(table, file, text)
    for imp in table.imports.get(file, []):
        defined.update(imp.names)
    table.variables[file] = defined | _JS_GLOBALS
    if profiler is not None and _regex_t0 is not None:
        profiler.add("ast_processing",
                     (time.monotonic() - _regex_t0) * 1000.0, files=1)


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


def _collect_js_imports_and_strings(table: SymbolTable, file: str, text: str):
    for match in re.finditer(
        r"""import\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]""", text
    ):
        _record_js_import(table, file, match.group(1),
                          text.count("\n", 0, match.start()) + 1,
                          names=_js_import_binding_names(match.group(0)),
                          source_names=_js_import_source_names(match.group(0)))
    for match in re.finditer(r"""require\(\s*['"]([^'"]+)['"]\s*\)""", text):
        _record_js_import(table, file, match.group(1),
                          text.count("\n", 0, match.start()) + 1)
    for match in re.finditer(r"""['"]([^'"]*(?:/v1/|SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM)[^'"]*)['"]""", text):
        value = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        _scan_string_for_sql_and_api(value, file, line, table)


def _record_js_import(table: SymbolTable, file: str, module: str, line: int,
                      names: list[str] | None = None,
                      source_names: list[str] | None = None):
    is_local = module.startswith(".") or module.startswith("/")
    table.imports.setdefault(file, []).append(
        Import(module=module, file=file, line=line, is_local=is_local,
               names=list(names or []),
               source_names=list(source_names or []))
    )
    if not is_local:
        if module.startswith("@"):
            parts = module.split("/")
            top = "/".join(parts[:2]) if len(parts) >= 2 else module
        else:
            top = module.split("/")[0]
        table.package_imports.setdefault(top, []).append((file, line))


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

    def node_text(node) -> str:
        return text_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="replace"
        )

    def walk(node, current_func: FunctionDef | None = None,
             parent_type: str | None = None):
        ntype = node.type
        if ntype == "function_declaration":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = node_text(name_node)
                params, min_args, has_varargs, positional_count = _ts_params(
                    node, text_bytes)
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
                defined.add(name)
                defined.update(params)
                current_func = funcdef
        elif ntype in ("variable_declarator",):
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node is not None and name_node.type == "identifier":
                defined.add(node_text(name_node))
                if value_node is not None and value_node.type in (
                    "arrow_function", "function_expression", "function"
                ):
                    name = node_text(name_node)
                    params, min_args, has_varargs, positional_count = _ts_params(
                        value_node, text_bytes)
                    funcdef = FunctionDef(
                        name=name, file=file,
                        line=node.start_point[0] + 1, params=params, calls=[],
                        has_varargs=has_varargs, min_args=min_args,
                        positional_count=positional_count,
                        is_nested=current_func is not None,
                    )
                    table.functions.setdefault(name, []).append(funcdef)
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
                    if name == "require" and args_node is not None:
                        for arg in args_node.children:
                            if arg.type == "string":
                                _record_js_import(
                                    table, file,
                                    node_text(arg).strip("\"'"),
                                    node.start_point[0] + 1,
                                )
                    table.calls.setdefault(file, []).append(CallSite(
                        name=name, file=file,
                        line=node.start_point[0] + 1,
                        col=node.start_point[1], arg_count=arg_count,
                        is_attribute=False,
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
        elif ntype in ("arrow_function", "function_expression", "function"):
            # A bare callback (e.g. arr.every(x => x(v))): its parameters
            # are defined names, even though the function itself has no
            # name and is not the value of a variable declarator. (The
            # declarator branch above handles named arrows; this branch
            # catches callbacks passed straight to another call.)
            defined.update(_ts_params(node, text_bytes)[0])
        elif ntype == "identifier":
            # A name being READ (not defined): a call callee, a value
            # passed to another function, a callback stored in a
            # variable. Definition names are skipped via parent_type:
            # the name of a function, variable, parameter or import is
            # a binding, not a use — recording it would make every
            # function look used and R5 would never fire.
            if parent_type not in _JS_DEF_PARENT_TYPES:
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
                _record_js_import(table, file, module,
                                  node.start_point[0] + 1, names=names)
                defined.update(names)
        elif ntype == "export_statement":
            text_of = node_text(node)
            for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)", text_of):
                _note_exported(table, file, m.group(1))
        elif ntype == "string":
            raw = node_text(node).strip("\"'`")
            _scan_string_for_sql_and_api(
                raw, file, node.start_point[0] + 1, table
            )
        for child in node.children:
            walk(child, current_func, ntype)

    t0 = time.monotonic()
    walk(tree.root_node)
    if profiler is not None:
        profiler.add("ast_processing", (time.monotonic() - t0) * 1000.0,
                     files=1)
    table.variables[file] = defined | _JS_GLOBALS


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
# Config keys and DB tables
# ---------------------------------------------------------------------------


def _collect_config_and_tables(table: SymbolTable, root: Path, files: list[str],
                               texts: dict[str, str | None] | None = None):
    """Collect config keys (config.json) and DB tables (*.sql).

    With *texts* given (the shared scan context, Phase 5) the texts
    come from the context instead of being re-read from disk;
    otherwise each file is read here, as before.
    """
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


def _read_text(root: Path, rel: str) -> str | None:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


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
    "build",
]
