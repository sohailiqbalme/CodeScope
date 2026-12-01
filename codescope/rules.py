"""CodeScope rule engine — own compiler rules R1-R10 + B1-B6 + SYNTAX.

Every rule is one small function returning ``list[Finding]``; all
findings carry ``tool="codescope"``. Rule numbering follows DESIGN.md
(the TASK numbering, which differs from the proposal table):

- R1 cross-file undefined function (called, defined nowhere)
- R2 cross-file wrong argument count
- R3 duplicate definition across files
- R4 circular import (Python only)
- R5 dead function, never called in the whole project
- R6 company-banned old function (replacement named in the message)
- R7 missing config key (only when a config.json exists)
- R8 missing DB table (only when a schema / migration exists)
- R9 deprecated package actually used (future-error)
- R10 old API version v1 in code (future-error)
- B1 undefined variable (single file), B2 duplicate definition (same
  scope), B3 wrong argument count (same file), B4 missing import/module,
  B5 unreachable code after return, B6 possible division by zero.

``run_all(root, files, table)`` runs them all against the finished
whole-project symbol table.
"""
from __future__ import annotations

import ast
import builtins
import importlib.util
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from .config import BANNED_FUNCTIONS, DEPRECATED_PACKAGES
from .models import Finding, dedup_findings
from .parser import parse_js, parse_python

if TYPE_CHECKING:
    from .symbol_table import SymbolTable

__all__ = ["run_all"]

# ---------------------------------------------------------------------------
# Allowlists — names a call may use without being defined in the project
# ---------------------------------------------------------------------------

_PYTHON_BUILTINS = set(dir(builtins)) | {
    # Names that are not builtins but are near-always available / idiomatic.
    "self", "cls", "print",
}

_JS_GLOBALS = {
    "console", "document", "window", "fetch", "setTimeout", "setInterval",
    "clearTimeout", "clearInterval", "require", "module", "exports",
    "process", "Buffer", "JSON", "Math", "Object", "Array", "String",
    "Number", "Boolean", "Promise", "Symbol", "Map", "Set", "WeakMap",
    "WeakSet", "Date", "RegExp", "Error", "parseInt", "parseFloat",
    "isNaN", "isFinite", "encodeURIComponent", "decodeURIComponent",
    "alert", "localStorage", "sessionStorage", "navigator", "location",
    "history", "globalThis", "__dirname", "__filename",
    # Test-framework globals (entry points, not project functions).
    "describe", "it", "test", "expect", "beforeEach", "afterEach",
    "beforeAll", "afterAll", "jest",
}

# Function names that are entry points, not dead code even if uncalled.
_ENTRY_POINT_NAMES = {
    "main", "__main__", "setup", "teardown", "setUp", "tearDown",
    "setUpClass", "tearDownClass", "run", "handler",
}


def _finding(rule_id: str, category: str, severity: str, file: str,
             line: int, message: str, fix: str = "", col: int = 0) -> Finding:
    return Finding(
        tool="codescope", rule_id=rule_id, category=category,
        severity=severity, file=file, line=line, col=col,
        message=message, fix=fix,
    )


def _read_text(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _is_python(rel: str) -> bool:
    return Path(rel).suffix.lower() == ".py"


def _is_js(rel: str) -> bool:
    return Path(rel).suffix.lower() in {".js", ".jsx", ".ts", ".tsx"}


# ---------------------------------------------------------------------------
# SYNTAX
# ---------------------------------------------------------------------------


def rule_syntax(root: Path, files: list[str]) -> list[Finding]:
    """SYNTAX: one Critical finding per file that fails to parse."""
    findings: list[Finding] = []
    for rel in files:
        if not (_is_python(rel) or _is_js(rel)):
            continue
        text = _read_text(root, rel)
        if _is_python(rel):
            _tree, error = parse_python(rel, text)
        else:
            _tree, error = parse_js(rel, text)
        if error is None:
            continue
        # A missing Tree-sitter install is a tooling gap, not a syntax error.
        if "tree-sitter is not installed" in error or "tree-sitter language" in error:
            continue
        match = re.search(r"line (\d+)", error)
        line = int(match.group(1)) if match else 0
        findings.append(_finding(
            "SYNTAX", "error", "Critical", rel, line,
            f"Syntax error in {rel}: {error}",
            fix="Fix the syntax error so the file parses.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Cross-file rules R1-R10
# ---------------------------------------------------------------------------


def _defined_names(table: SymbolTable) -> set[str]:
    """Every function / variable / class name defined anywhere."""
    names = set(table.functions.keys())
    for variables in table.variables.values():
        names.update(variables)
    return names


def _imported_names(table: SymbolTable, file: str) -> set[str]:
    """Names brought into *file* by its import statements.

    Both the module's top level (``import os`` brings in ``os``) and
    the individual binding names (``from x import helper`` and
    ``import {helper} from 'x'`` bring in ``helper``). The binding
    names matter: without them every imported helper looked like an
    undefined function (R1) or dead code (R5).
    """
    names: set[str] = set()
    for imp in table.imports.get(file, []):
        names.update(imp.names)
        if "." in imp.module:
            names.add(imp.module.split(".")[-1])
        elif imp.module:
            names.add(imp.module.split(".")[0])
    return names


def rule_r1_undefined_function(table: SymbolTable) -> list[Finding]:
    """R1: a function called here is defined in no file of the project.

    Only bare ``name(...)`` calls are checked (``obj.method(...)`` calls
    belong to an object the analyzer cannot see). Python builtins,
    JavaScript globals, imported names and names defined anywhere in the
    project (functions, variables, parameters) are allowed.
    """
    findings: list[Finding] = []
    defined = _defined_names(table)
    for file, sites in table.calls.items():
        imported = _imported_names(table, file)
        allowed = defined | imported
        for site in sites:
            if site.is_attribute:
                continue
            name = site.name
            if name in allowed or name in _PYTHON_BUILTINS or name in _JS_GLOBALS:
                continue
            if name.startswith("__") and name.endswith("__"):
                continue
            findings.append(_finding(
                "R1", "error", "High", file, site.line,
                f"Function '{name}' is called here but is not defined "
                f"in any file of the project.",
                fix=f"Define '{name}' or import it from the file that has it.",
                col=site.col,
            ))
    return findings


def _arity_ok(site_arg_count: int, funcdef) -> bool:
    """True if *site_arg_count* fits the definition's arity."""
    if funcdef.has_varargs:
        return site_arg_count >= funcdef.min_args
    return funcdef.min_args <= site_arg_count <= len(funcdef.params)


def _arity_text(funcdef) -> str:
    if funcdef.has_varargs:
        return f"at least {funcdef.min_args}"
    if funcdef.min_args == len(funcdef.params):
        return f"{len(funcdef.params)}"
    return f"{funcdef.min_args}-{len(funcdef.params)}"


def rule_r2_wrong_arg_count(table: SymbolTable) -> list[Finding]:
    """R2: cross-file call with the wrong number of arguments.

    Only when the definition lives in ANOTHER file, exactly one
    unambiguous definition exists, and the arity is unambiguous
    (no *args/**kwargs, and defaults handled via min/max args).
    Same-file mismatches are B3's job.
    """
    findings: list[Finding] = []
    for file, sites in table.calls.items():
        for site in sites:
            if site.is_attribute or site.arg_count is None:
                continue
            defs = table.functions.get(site.name, [])
            if not defs:
                continue
            if any(d.file == file for d in defs):
                continue  # same-file definition: B3 handles it
            arities = {(d.min_args, len(d.params), d.has_varargs) for d in defs}
            if len(arities) != 1:
                continue  # several different definitions: ambiguous
            funcdef = defs[0]
            if _arity_ok(site.arg_count, funcdef):
                continue
            findings.append(_finding(
                "R2", "error", "High", file, site.line,
                f"Function '{site.name}' is defined in {funcdef.file} "
                f"with {_arity_text(funcdef)} argument(s) but is called "
                f"here with {site.arg_count}.",
                fix=f"Call '{site.name}' with {_arity_text(funcdef)} "
                    f"argument(s), or change its definition in {funcdef.file}.",
                col=site.col,
            ))
    return findings


def _js_local_target(importer_file: str, module: str,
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


def _import_components(table: SymbolTable, files: list[str]) -> dict[str, int]:
    """Connected components of the project's local-import graph.

    Two files are in the same component when one imports the other
    (directly or through other project files). Files that never import
    each other — separate example programs, separate test files — are
    in different components, so a name defined in both cannot collide.
    Returns {file: component_id}.
    """
    file_set = set(files)
    neighbours: dict[str, set[str]] = {f: set() for f in files}
    for file in files:
        for imp in table.imports.get(file, []):
            target = None
            if _is_python(file):
                if imp.is_local:
                    target = _resolve_local_import(file, imp, table, files)
            elif _is_js(file):
                target = _js_local_target(file, imp.module, files)
            if target is not None and target in file_set and target != file:
                neighbours[file].add(target)
                neighbours[target].add(file)
    component: dict[str, int] = {}
    next_id = 0
    for start in files:
        if start in component:
            continue
        stack = [start]
        component[start] = next_id
        while stack:
            node = stack.pop()
            for other in neighbours.get(node, ()):
                if other not in component:
                    component[other] = next_id
                    stack.append(other)
        next_id += 1
    return component


def rule_r3_duplicate_definition(table: SymbolTable) -> list[Finding]:
    """R3: the same top-level function is defined twice where the two
    definitions can actually collide.

    A name repeated in different files is normal, not an error, when
    the files never import each other (separate example programs,
    separate test files) — and a method named ``__init__`` or ``close``
    in one class is a different function from the same name in another
    class. So R3 only fires when:
    - the definitions are top-level (not methods inside a class), and
      not dunder names, and
    - at least two of the defining files are in the same connected
      component of the local-import graph (one imports the other, or
      both are imported by the same file), so one definition can
      actually hide the other.
    """
    findings: list[Finding] = []
    files = list(table.files)
    component = _import_components(table, files)
    for name, defs in sorted(table.functions.items()):
        if name.startswith("__") and name.endswith("__"):
            continue
        top_level = [d for d in defs if not d.is_method and not d.is_nested]
        if len(top_level) < 2:
            continue
        by_component: dict[int, list] = {}
        for funcdef in top_level:
            by_component.setdefault(
                component.get(funcdef.file, -1), []).append(funcdef)
        for comp_files in by_component.values():
            if len({d.file for d in comp_files}) < 2:
                continue
            ordered = sorted(comp_files, key=lambda d: (d.file, d.line))
            files_involved = sorted({d.file for d in ordered})
            for extra in ordered[1:]:
                findings.append(_finding(
                    "R3", "warning", "Medium", extra.file, extra.line,
                    f"Function '{name}' is defined in more than one file "
                    f"that import each other: {', '.join(files_involved)}. "
                    f"One definition hides the other.",
                    fix=f"Keep one definition of '{name}' and import it "
                        f"where it is needed.",
                ))
    return findings


def _resolve_local_import(importer_file: str, imp, table: SymbolTable,
                          files: list[str]) -> str | None:
    """Resolve a local import to the relative file it points at, or None."""
    if imp.module.startswith("."):
        # Relative import: resolve against the importer's directory.
        base = Path(importer_file).parent
        level = len(imp.module) - len(imp.module.lstrip("."))
        for _ in range(level - 1):
            base = base.parent
        rest = imp.module.lstrip(".")
        candidates = []
        if rest:
            stem = rest.replace(".", "/")
            candidates = [f"{stem}.py", f"{stem}/__init__.py"]
        else:
            candidates = ["__init__.py"]
        for cand in candidates:
            target = (base / cand).as_posix()
            if target in files:
                return target
        return None
    top = imp.module.split(".")[0]
    stem = imp.module.replace(".", "/")
    for cand in (f"{stem}.py", f"{stem}/__init__.py"):
        if cand in files:
            return cand
    return None


def rule_r4_circular_import(table: SymbolTable) -> list[Finding]:
    """R4: the import graph has a cycle (Python only).

    One finding per distinct cycle, reported on the first file of the
    cycle at the line of the import that closes the loop.
    """
    files = [f for f in table.files if _is_python(f)]
    file_set = set(files)
    graph: dict[str, list[tuple[str, int]]] = {f: [] for f in files}
    for file in files:
        for imp in table.imports.get(file, []):
            if not imp.is_local:
                continue
            target = _resolve_local_import(file, imp, table, files)
            if target is not None and target in file_set and target != file:
                graph[file].append((target, imp.line))
    findings: list[Finding] = []
    seen_cycles: set[tuple[str, ...]] = set()
    visiting: list[str] = []
    visited: set[str] = set()

    def visit(node: str):
        visiting.append(node)
        for target, line in graph.get(node, []):
            if target in visiting:
                idx = visiting.index(target)
                cycle = tuple(visiting[idx:])
                # Normalise rotation so the same cycle is found once.
                start = cycle.index(min(cycle))
                norm = cycle[start:] + cycle[:start]
                if norm in seen_cycles:
                    continue
                seen_cycles.add(norm)
                chain = " -> ".join(cycle) + f" -> {target}"
                findings.append(_finding(
                    "R4", "error", "High", node, line,
                    f"Circular import: {chain}.",
                    fix="Move the shared code into a third module that "
                        "both files import, instead of importing each other.",
                ))
            elif target not in visited:
                visit(target)
        visiting.pop()
        visited.add(node)

    for file in files:
        if file not in visited:
            visit(file)
    return findings


def rule_r5_dead_function(table: SymbolTable) -> list[Finding]:
    """R5: a top-level function defined in the project is never called
    anywhere — and is not part of the project's public surface.

    Only top-level functions are checked: a method belongs to its
    class, and its callers may be outside the project. A function is
    NOT dead when it is:
    - decorated (framework / CLI entry points such as @click.command),
    - imported by name from another file of the project (public API),
    - listed in a module-level ``__all__``,
    - an entry-point name (main, setup, ...), a test function, a
      dunder name, or exported from a JS/TS module,
    - defined in a test file.
    A call counts whether it is bare (``name(...)``) or a method call
    (``obj.name(...)``).
    """
    called: set[str] = set()
    for sites in table.calls.values():
        for site in sites:
            called.add(site.name)
    imported_anywhere: set[str] = set()
    for imports in table.imports.values():
        for imp in imports:
            imported_anywhere.update(imp.names)
    findings: list[Finding] = []
    for name, defs in sorted(table.functions.items()):
        if name in called:
            continue
        if name in _ENTRY_POINT_NAMES or name.startswith("test_"):
            continue
        if name.startswith("__") and name.endswith("__"):
            continue
        if name in table.exported_functions:
            continue
        if name in imported_anywhere:
            continue
        if name in table.dunder_all:
            continue
        for funcdef in defs:
            if funcdef.is_method or funcdef.is_nested or funcdef.decorated:
                continue
            if Path(funcdef.file).name.startswith("test_") or funcdef.file.endswith("_test.py"):
                continue
            findings.append(_finding(
                "R5", "warning", "Medium", funcdef.file, funcdef.line,
                f"Function '{name}' is never called anywhere in the "
                f"project (dead code).",
                fix=f"Remove '{name}' if it is no longer needed, or call "
                    f"it from the code that should use it.",
            ))
    return findings


def rule_r6_banned_function(table: SymbolTable) -> list[Finding]:
    """R6: a company-banned old function is used; the message names the replacement."""
    findings: list[Finding] = []
    for file, sites in table.calls.items():
        for site in sites:
            if site.name not in BANNED_FUNCTIONS:
                continue
            replacement = BANNED_FUNCTIONS[site.name]
            findings.append(_finding(
                "R6", "future-error", "High", file, site.line,
                f"Old function '{site.name}' is banned; use "
                f"'{replacement}' instead.",
                fix=f"Replace '{site.name}' with '{replacement}'.",
                col=site.col,
            ))
    return findings


def rule_r7_missing_config_key(table: SymbolTable) -> list[Finding]:
    """R7: config["KEY"] / config.KEY where KEY is not in config.json.

    Only runs when a config.json exists in the project.
    """
    if not table.has_config:
        return []
    findings: list[Finding] = []
    for use in table.config_uses:
        if use.key in table.config_keys:
            continue
        findings.append(_finding(
            "R7", "error", "High", use.file, use.line,
            f"Config key '{use.key}' is used here but is not defined "
            f"in config.json.",
            fix=f"Add '{use.key}' to config.json, or fix the key name.",
        ))
    return findings


def rule_r8_missing_db_table(table: SymbolTable) -> list[Finding]:
    """R8: SQL in code names a table that no schema / migration creates.

    Only runs when a *.sql file exists in the project.
    """
    if not table.has_schema:
        return []
    known = {t.lower() for t in table.db_tables}
    findings: list[Finding] = []
    for use in table.sql_uses:
        if use.table.lower() in known:
            continue
        findings.append(_finding(
            "R8", "error", "High", use.file, use.line,
            f"SQL {use.statement} uses table '{use.table}', which is "
            f"not created by any schema or migration file.",
            fix=f"Create the '{use.table}' table, or fix the table name.",
        ))
    return findings


# Import names a deprecated package may appear under in code, where
# the import name differs from the package name (e.g. pycrypto is
# imported as Crypto). Identity entries (moment, nose) are listed so
# the mapping is explicit and complete for the deprecated list.
_R9_IMPORT_ALIASES = {
    "pycrypto": ["Crypto"],
    "moment": ["moment"],
    "nose": ["nose"],
    "pillow": ["PIL"],
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
}


def rule_r9_deprecated_package(table: SymbolTable) -> list[Finding]:
    """R9: a deprecated package that is actually imported and used.

    A package only listed in a manifest but never imported is NOT
    reported (per the proposal: deprecated AND actually used).

    Some packages are imported under a different name than the package
    name (e.g. ``pycrypto`` is imported as ``Crypto``), so the check
    also looks up those import names in the symbol table. The symbol
    table itself is unchanged — it still records the name as imported.
    """
    findings: list[Finding] = []
    for package, replacement in sorted(DEPRECATED_PACKAGES.items()):
        uses = list(table.package_imports.get(package, []))
        for alias in _R9_IMPORT_ALIASES.get(package, []):
            uses.extend(table.package_imports.get(alias, []))
        uses = sorted(set(uses))
        if not uses:
            continue
        first_by_file: dict[str, int] = {}
        for file, line in uses:
            first_by_file[file] = min(line, first_by_file.get(file, line))
        for file, line in sorted(first_by_file.items()):
            findings.append(_finding(
                "R9", "future-error", "High", file, line,
                f"Deprecated package '{package}' is imported and used "
                f"here ({len(uses)} import(s) in the project); "
                f"replace it with {replacement}.",
                fix=f"Replace '{package}' with {replacement}.",
            ))
    return findings


def rule_r10_old_api_version(table: SymbolTable) -> list[Finding]:
    """R10: a string literal uses the old v1 API version."""
    findings: list[Finding] = []
    for use in table.api_uses:
        findings.append(_finding(
            "R10", "future-error", "Medium", use.file, use.line,
            f"Old API version in URL: {use.url!r}. The v1 API will shut "
            f"down; use v2.",
            fix="Change the URL from /v1/ to /v2/.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Basic single-file rules B1-B6 (Python AST)
# ---------------------------------------------------------------------------


class _ScopeChecker(ast.NodeVisitor):
    """Check one Python file's scopes for B1, B2, B3, B5, B6."""

    def __init__(self, file: str, table: SymbolTable):
        self.file = file
        self.table = table
        self.findings: list[Finding] = []
        self.zero_vars: set[str] = set()  # names assigned literal 0 here
        # Scope stack: each scope is a set of defined names.
        self.scopes: list[set[str]] = [set(_PYTHON_BUILTINS)]
        # Definitions per scope, for B2 (function/class names only).
        self.scope_defs: list[dict[str, int]] = [{}]

    # -- scope helpers ------------------------------------------------------
    def _define(self, name: str):
        self.scopes[-1].add(name)

    def _is_defined(self, name: str) -> bool:
        return any(name in scope for scope in reversed(self.scopes))

    def _push_scope(self):
        self.scopes.append(set())
        self.scope_defs.append({})

    def _pop_scope(self):
        self.scopes.pop()
        self.scope_defs.pop()

    def _add_def(self, node, name: str):
        seen = self.scope_defs[-1].get(name)
        if seen is not None:
            self.findings.append(_finding(
                "B2", "warning", "Medium", self.file, node.lineno,
                f"'{name}' is defined twice in the same scope "
                f"(first at line {seen}).",
                fix=f"Rename one of the '{name}' definitions.",
            ))
        else:
            self.scope_defs[-1][name] = node.lineno
        self._define(name)

    # -- generic visiting ---------------------------------------------------
    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            if not self._is_defined(node.id):
                self.findings.append(_finding(
                    "B1", "error", "High", self.file, node.lineno,
                    f"Variable '{node.id}' is used here but is never "
                    f"defined in this file.",
                    fix=f"Define '{node.id}' before using it, or import it.",
                    col=node.col_offset,
                ))

    def visit_Assign(self, node: ast.Assign):
        self.visit(node.value)
        if (
            isinstance(node.value, ast.Constant)
            and node.value.value == 0
            and isinstance(node.value.value, (int, float))
            and not isinstance(node.value.value, bool)
        ):
            for target in node.targets:
                for name in _assign_target_names(target):
                    self.zero_vars.add(name)
        for target in node.targets:
            for name in _assign_target_names(target):
                self._define(name)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self.visit(node.value)
        for name in _assign_target_names(node.target):
            self._define(name)

    def visit_AugAssign(self, node: ast.AugAssign):
        self.visit(node.value)
        for name in _assign_target_names(node.target):
            self._define(name)

    def visit_NamedExpr(self, node: ast.NamedExpr):
        self.visit(node.value)
        self._define(node.target.id)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        self._add_def(node, node.name)
        # Defaults and decorators belong to the enclosing scope.
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in node.args.defaults + node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        if node.returns is not None:
            self.visit(node.returns)
        self._push_scope()
        for arg in (
            node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        ):
            self._define(arg.arg)
        if node.args.vararg is not None:
            self._define(node.args.vararg.arg)
        if node.args.kwarg is not None:
            self._define(node.args.kwarg.arg)
        self._check_block(node.body)
        self._pop_scope()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef):
        self._add_def(node, node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        self._push_scope()
        self._check_block(node.body)
        self._pop_scope()

    def visit_Lambda(self, node: ast.Lambda):
        self._push_scope()
        for arg in node.args.args + node.args.kwonlyargs:
            self._define(arg.arg)
        self.visit(node.body)
        self._pop_scope()

    def visit_ListComp(self, node):
        self._visit_comprehension(node)

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def _visit_comprehension(self, node):
        self._push_scope()
        for gen in node.generators:
            self.visit(gen.iter)
            for name in _assign_target_names(gen.target):
                self._define(name)
            for cond in gen.ifs:
                self.visit(cond)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self._pop_scope()

    def visit_For(self, node: ast.For | ast.AsyncFor):
        self.visit(node.iter)
        for name in _assign_target_names(node.target):
            self._define(name)
        self._check_block(node.body)
        self._check_block(node.orelse)

    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With | ast.AsyncWith):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _assign_target_names(item.optional_vars):
                    self._define(name)
        self._check_block(node.body)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.name:
            self._define(node.name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self._define(alias.asname or alias.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            if alias.name != "*":
                self._define(alias.asname or alias.name)

    def visit_Call(self, node: ast.Call):
        # B3: same-file wrong argument count (definition in this file).
        func = node.func
        if isinstance(func, ast.Name):
            defs = [d for d in self.table.functions.get(func.id, [])
                    if d.file == self.file]
            arg_count: int | None = None
            ambiguous = any(isinstance(a, ast.Starred) for a in node.args) or any(
                kw.arg is None for kw in node.keywords
            )
            if not ambiguous:
                arg_count = len(node.args) + len(node.keywords)
            if defs and arg_count is not None:
                arities = {(d.min_args, len(d.params), d.has_varargs) for d in defs}
                if len(arities) == 1:
                    funcdef = defs[0]
                    if not _arity_ok(arg_count, funcdef):
                        self.findings.append(_finding(
                            "B3", "warning", "Medium", self.file, node.lineno,
                            f"Function '{func.id}' is defined in this file "
                            f"with {_arity_text(funcdef)} argument(s) but is "
                            f"called here with {arg_count}.",
                            fix=f"Call '{func.id}' with "
                                f"{_arity_text(funcdef)} argument(s).",
                            col=node.col_offset,
                        ))
        # The callee name itself is R1's job (cross-file undefined
        # function), not B1's: visit the arguments, and for obj.method()
        # calls also the object, but never the bare callee Name.
        if isinstance(func, ast.Name):
            for arg in node.args:
                self.visit(arg)
            for kw in node.keywords:
                self.visit(kw.value)
        else:
            self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp):
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            divisor = node.right
            is_zero = False
            if (
                isinstance(divisor, ast.Constant)
                and divisor.value == 0
                and isinstance(divisor.value, (int, float))
                and not isinstance(divisor.value, bool)
            ):
                is_zero = True
            elif isinstance(divisor, ast.Name) and divisor.id in self.zero_vars:
                is_zero = True
            if is_zero:
                self.findings.append(_finding(
                    "B6", "warning", "Medium", self.file, node.lineno,
                    "Possible division by zero: the divisor here is 0.",
                    fix="Check that the divisor is not 0 before dividing.",
                    col=node.col_offset,
                ))
        self.generic_visit(node)

    def _check_block(self, stmts: list[ast.stmt]):
        """Visit a statement list; flag statements after a terminator (B5)."""
        terminated = False
        for stmt in stmts:
            if terminated:
                self.findings.append(_finding(
                    "B5", "warning", "Medium", self.file, stmt.lineno,
                    "Unreachable code: this statement comes after a "
                    "return / raise / break / continue and never runs.",
                    fix="Remove the unreachable code, or move it before "
                        "the return.",
                ))
                self.visit(stmt)
                continue
            self.visit(stmt)
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                terminated = True


def _assign_target_names(node) -> list[str]:
    names: list[str] = []
    if isinstance(node, ast.Name):
        names.append(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.extend(_assign_target_names(elt))
    elif isinstance(node, ast.Starred):
        names.extend(_assign_target_names(node.value))
    return names


def rule_b1_b2_b3_b5_b6(root: Path, files: list[str],
                      table: SymbolTable) -> list[Finding]:
    """B1/B2/B3/B5/B6: single-file checks on each Python file's AST."""
    findings: list[Finding] = []
    for rel in files:
        if not _is_python(rel):
            continue
        text = _read_text(root, rel)
        tree, _error = parse_python(rel, text)
        if tree is None:
            continue  # syntax error already reported as SYNTAX
        checker = _ScopeChecker(rel, table)
        # Module scope: collect all top-level definitions first, so a
        # name used before its later definition is not flagged.
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                checker._define(stmt.name)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    checker._define(alias.asname or alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        checker._define(alias.asname or alias.name)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    for name in _assign_target_names(target):
                        checker._define(name)
        checker._check_block(tree.body)
        findings.extend(checker.findings)
    return findings


# ---------------------------------------------------------------------------
# B4: missing import / module
# ---------------------------------------------------------------------------


def rule_b4_missing_import(table: SymbolTable) -> list[Finding]:
    """B4: an imported local file does not exist in the project.

    Only unconditional top-level imports are checked. An import is
    NOT flagged when it is guarded — inside ``try`` / ``except``,
    inside an ``if`` (``if TYPE_CHECKING:``, version checks, server
    choice), or inside a function or method body (lazy import, e.g.
    a server adapter that is only loaded when that server is chosen).
    Stdlib modules, modules installed in this environment, files that
    exist in the project, and modules whose dotted path matches a
    project file by suffix (``complex.cli`` -> ``.../complex/cli.py``)
    are fine. Relative imports are resolved against the importing
    file's folder.
    """
    findings: list[Finding] = []
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    file_set = set(table.files)
    for file, imports in table.imports.items():
        if not _is_python(file):
            continue
        for imp in imports:
            if imp.guarded:
                continue
            if imp.module.startswith("."):
                # Relative imports are marked is_local whether or not
                # they resolve, so they must be checked before the
                # is_local skip below (otherwise a bad relative import
                # could never be flagged).
                target = _resolve_local_import(file, imp, table, table.files)
                if target is None:
                    findings.append(_finding(
                        "B4", "error", "High", file, imp.line,
                        f"Relative import '{imp.module}' does not resolve "
                        f"to any file in the project.",
                        fix="Fix the relative import path.",
                    ))
                continue
            if imp.is_local:
                continue
            if not imp.module:
                continue
            top = imp.module.split(".")[0]
            if top in stdlib:
                continue
            # A dotted path that matches a project file by suffix is a
            # package import that works when its parent is on sys.path:
            # 'complex.cli' -> 'examples/complex/complex/cli.py',
            # 'testserver.server' -> 'tests/testserver/server.py'.
            stem = imp.module.replace(".", "/")
            if any(
                f == f"{stem}.py"
                or f.endswith(f"/{stem}.py")
                or f == f"{stem}/__init__.py"
                or f.endswith(f"/{stem}/__init__.py")
                for f in file_set
            ):
                continue
            try:
                found = importlib.util.find_spec(top) is not None
            except Exception:
                found = False
            if not found:
                findings.append(_finding(
                    "B4", "error", "High", file, imp.line,
                    f"Module '{imp.module}' is imported here but no such "
                    f"module or file exists in the project.",
                    fix=f"Add the missing '{top}' module, or fix the "
                        f"import name.",
                ))
    return findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def run_all(root: str | Path, files, table: SymbolTable) -> list[Finding]:
    """Run every own rule (R1-R10, B1-B6, SYNTAX) and return the findings.

    *root* is the project root, *files* are paths relative to it (as
    returned by :func:`codescope.input.discover_files`), and *table* is
    the finished whole-project symbol table from
    :func:`codescope.symbol_table.build`.
    """
    root = Path(root)
    rel_files = [Path(f).as_posix() for f in files]
    findings: list[Finding] = []
    findings.extend(rule_syntax(root, rel_files))
    findings.extend(rule_r1_undefined_function(table))
    findings.extend(rule_r2_wrong_arg_count(table))
    findings.extend(rule_r3_duplicate_definition(table))
    findings.extend(rule_r4_circular_import(table))
    findings.extend(rule_r5_dead_function(table))
    findings.extend(rule_r6_banned_function(table))
    findings.extend(rule_r7_missing_config_key(table))
    findings.extend(rule_r8_missing_db_table(table))
    findings.extend(rule_r9_deprecated_package(table))
    findings.extend(rule_r10_old_api_version(table))
    findings.extend(rule_b1_b2_b3_b5_b6(root, rel_files, table))
    findings.extend(rule_b4_missing_import(table))
    findings = dedup_findings(findings)
    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings
