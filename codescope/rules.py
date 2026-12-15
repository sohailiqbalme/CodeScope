# Checks syntax trees and project symbols for local B rules and cross-file R rules. Sends Finding
# records to scanner.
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

Severity context: every own-rule finding above Low in test /
fixture / example / docs context is capped at Low and labelled,
exactly as external-tool findings are in the normalizer (the
context definition is shared: normalizer.path_context).
Production code keeps full severity. SYNTAX is capped like every
other rule (round-3 audit: a placeholder static-file fixture under
test/ is not a Critical production breakage); a production file
that does not parse stays Critical.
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
from .normalizer import is_fixture_data_path, path_context, syntax_message
from .parser import parse_js, parse_python
from .symbol_table import (
    JS_GLOBALS as _JS_GLOBALS,
    JS_KEYWORDS as _JS_KEYWORDS,
    ImportResolver,
    declared_import_names as _declared_import_names,
    js_local_target as _js_local_target,
    resolve_local_import as _resolve_local_import,
    resolved_local_target as _resolved_local_target,
)
from .symbol_table import _normalize_package_name, is_old_api_url

if TYPE_CHECKING:
    from .symbol_table import SymbolTable

__all__ = ["run_all"]

# ---------------------------------------------------------------------------
# Allowlists — names a call may use without being defined in the project
# ---------------------------------------------------------------------------

_PYTHON_BUILTINS = set(dir(builtins)) | {
    # Names that are not builtins but are near-always available / idiomatic.
    "self", "cls", "print",
    # Type-checker builtins: mypy / pyright provide reveal_type (and
    # mypy's reveal_locals) in files written for the type checker;
    # calling one is not an undefined function (attrs'
    # dataclass_transform_example.py, round-3 audit).
    "reveal_type", "reveal_locals",
}

# Top-level modules of the Python standard library live with the
# resolver now (symbol_table._STDLIB_TOP_LEVELS) — the import
# resolver must not map a stdlib import to a same-named project file.

# Module-level names the Python import system sets in every module —
# they are defined by the runtime, not by code in the file, so B1
# must never flag them (bottle's test files use __file__ everywhere)
# and R1/R2 must never treat a call to them as unresolved.
_MODULE_DUNDERS = {
    "__file__", "__name__", "__package__", "__loader__", "__spec__",
    "__cached__", "__builtins__", "__path__",
}

_PYTHON_BUILTINS |= _MODULE_DUNDERS

# _JS_GLOBALS / _JS_KEYWORDS come from symbol_table (single source):
# ECMAScript + Node + Web built-ins and test-runner globals
# (Mocha's before/after/describe/it, Jest, ...). The incomplete
# copy that used to live here produced 99 false R1 findings in the
# 2026-12-12 audit. Keywords (await, yield, ...) are never callees,
# so R1/R2 skip them even if a cached record holds such a call site.

# Function names that are entry points, not dead code even if uncalled.
_ENTRY_POINT_NAMES = {
    "main", "__main__", "setup", "teardown", "setUp", "tearDown",
    "setUpClass", "tearDownClass", "run", "handler",
}


_SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


# Called by _add_def, visit_Name. Inputs: rule_id, category, severity, file, line, message, fix,
# col. Returns Finding.
def _finding(rule_id: str, category: str, severity: str, file: str,
             line: int, message: str, fix: str = "", col: int = 0) -> Finding:
    """Build one own-rule finding, with the context severity cap.

    Own rules get the same test / fixture / example / docs context
    cap the external tools got in the 2026-12-12 false-positive
    audit (normalizer.path_context is the single definition of
    those contexts, so the two can never drift apart): a finding
    above Low in non-production context is capped at Low and
    labelled ``[test-context: severity capped at Low]`` (etc.).
    Production paths keep full severity. The label is added only
    when the severity is actually lowered — a finding that is
    already Low (R5) is not labelled as capped, which would be
    false information. SYNTAX gets the same cap (round-3 audit):
    an intentional placeholder fixture under test/ (rack's
    ``### TestFile ###`` static assets) is not a Critical breakage,
    while a production file that does not parse keeps Critical.
    """
    if _SEVERITY_RANK.get(severity, 1) > 0:
        context = path_context(file)
        if context is not None:
            severity = "Low"
            message += f" [{context}-context: severity capped at Low]"
    return Finding(
        tool="codescope", rule_id=rule_id, category=category,
        severity=severity, file=file, line=line, col=col,
        message=message, fix=fix,
    )


# Called by visit_Match, _bound_names_in_block. Inputs: pattern. Returns set[str].
def _pattern_capture_names(pattern) -> set[str]:
    """Names a ``match`` case pattern binds (capture patterns).

    ``case C(a):`` binds ``a`` (a positional MatchAs), ``case
    C(a=a, b=b):`` binds ``a`` and ``b`` (keyword MatchAs), ``case
    [first, *rest]:`` binds ``rest`` (MatchStar) and ``case {**extra}:``
    binds ``extra`` (MatchMapping's rest). A dotted value pattern
    (``case Color.RED:``) and a class pattern's class name bind
    nothing. Without this, every capture read as undefined (false
    B1, attrs' test_pattern_matching.py — round-3 audit).
    """
    names: set[str] = set()
    for node in ast.walk(pattern):
        if isinstance(node, ast.MatchAs) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchStar) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


# Called by visit_FunctionDef, rule_b1_b2_b3_b5_b6. Inputs: stmts. Returns set[str].
def _bound_names_in_block(stmts: list[ast.stmt]) -> set[str]:
    """Names bound anywhere in these statements.

    Recurses into ``if`` / ``try`` / ``with`` / ``for`` blocks but
    NOT into nested functions, classes, lambdas or comprehensions
    (those are separate scopes; their bindings are not visible here).
    The name of a nested definition IS bound here, but its body is
    not entered. Used so that:

    - a name imported inside ``if TYPE_CHECKING:`` at module level
      (e.g. ``TypeIs`` in requests' ``_types.py``) counts as defined
      for an annotation written above the import, and
    - a name assigned later in a function (``host``/``port`` bound by
      a ``with`` after a nested handler is defined, ``other_cmd``
      defined after the nested ``cli`` that invokes it) counts as
      defined inside a closure that uses it before the assignment
      runs — the closure only runs after the assignment has happened.
    """
    names: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef, ast.Lambda, ast.comprehension)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                names.add(node.name)
            continue  # separate scope: name bound, body not entered
        if isinstance(node, ast.Assign):
            for target in node.targets:
                names.update(_assign_target_names(target))
        elif isinstance(node, ast.AnnAssign):
            names.update(_assign_target_names(node.target))
        elif isinstance(node, ast.AugAssign):
            names.update(_assign_target_names(node.target))
        elif isinstance(node, ast.NamedExpr):
            names.add(node.target.id)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            names.update(_assign_target_names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    names.update(_assign_target_names(item.optional_vars))
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                names.add(node.name)
        elif isinstance(node, ast.match_case):
            # Capture-pattern bindings live in the enclosing scope
            # (like for/with targets): code after the match may read
            # them when the case matched.
            names.update(_pattern_capture_names(node.pattern))
        stack.extend(ast.iter_child_nodes(node))
    return names


# Called by _add_def. Inputs: node. Returns bool.
def _has_overload_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True when a function is a ``@typing.overload`` variant.

    Overloads are intentional repeats of the same name with different
    signatures (plus one real implementation); flagging them as
    duplicate definitions (B2) is wrong.
    """
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id == "overload":
            return True
        if isinstance(decorator, ast.Attribute) and decorator.attr == "overload":
            return True
    return False


# Called by visit_BinOp, rule_r5_dead_function. Inputs: rel_path. Returns bool.
def _is_test_file(rel_path: str) -> bool:
    """True for test files (same rule as the jscpd filter)."""
    parts = Path(rel_path).parts
    if any(part in {"test", "tests", "spec", "__tests__"} for part in parts):
        return True
    name = Path(rel_path).name
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )


# Read the source evidence used by this analysis pass, keeping decoding policy local.
# Called by rule_syntax, rule_b1_b2_b3_b5_b6. Inputs: root, rel. Returns str.
def _read_text(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# Select Python inputs for the AST-based checks.
# Called by rule_syntax, rule_b1_b2_b3_b5_b6. Inputs: rel. Returns bool.
def _is_python(rel: str) -> bool:
    return Path(rel).suffix.lower() == ".py"


# Select JavaScript-family inputs for the corresponding checks.
# Called by wraps_dir, importable. Inputs: rel. Returns bool.
def _is_js(rel: str) -> bool:
    return Path(rel).suffix.lower() in {".js", ".jsx", ".ts", ".tsx"}


# ---------------------------------------------------------------------------
# SYNTAX
# ---------------------------------------------------------------------------


# Called by run_per_file_rules. Inputs: root, files, context. Returns list[Finding].
def rule_syntax(root: Path, files: list[str], context=None) -> list[Finding]:
    """SYNTAX: one finding per file that fails to parse.

    Critical in production code; capped at Low (labelled) in test /
    example / docs context like every own rule. Test-fixture DATA
    (placeholder static assets, intentionally invalid resources —
    normalizer.is_fixture_data_path) is not reported at all: the
    invalid content is the fixture (round 3 phase 2b). Actual
    test source that does not parse stays Low. With *context*
    (the shared scan context, Phase 5) the stored parse error is
    used — the file is NOT re-read or re-parsed.
    """
    findings: list[Finding] = []
    for rel in files:
        if not (_is_python(rel) or _is_js(rel)):
            continue
        if is_fixture_data_path(rel):
            continue
        if context is not None:
            error = context.error(rel)
        else:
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
            # Canonical identity shared with Biome parse / Ruff
            # E999 so one unparseable file dedups to one finding.
            syntax_message(rel, line, error),
            fix="Fix the syntax error so the file parses.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Cross-file rules R1-R10
# ---------------------------------------------------------------------------


# Called by rule_r1_undefined_function. Inputs: table. Returns set[str].
def _defined_names(table: SymbolTable) -> set[str]:
    """Every function / variable / class name defined anywhere."""
    names = set(table.functions.keys())
    for variables in table.variables.values():
        names.update(variables)
    return names


# Called by visit_Call, rule_r1_undefined_function. Inputs: table, file. Returns set[str].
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


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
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
            if name in _JS_KEYWORDS:
                continue  # await/yield/... misparsed as a call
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


# Called by _arity_ok, visit_Call. Inputs: funcdef. Returns int.
def _max_args(funcdef) -> int:
    """Maximum number of arguments a call to *funcdef* may pass.

    The bound names in ``params`` are NOT the maximum: a destructured
    parameter (``function f({a, b})``) binds two names but takes one
    positional argument, so the maximum is the positional count
    (plus Python keyword-only parameters, which are passable as
    keywords). When no positional count was recorded, fall back to
    len(params) — the old behaviour.
    """
    if funcdef.positional_count is None:
        return len(funcdef.params)
    return funcdef.positional_count + funcdef.kwonly_count


# Called by visit_Call, rule_r2_wrong_arg_count. Inputs: site_arg_count, funcdef. Returns bool.
def _arity_ok(site_arg_count: int, funcdef) -> bool:
    """True if *site_arg_count* fits the definition's arity."""
    if funcdef.has_varargs:
        return site_arg_count >= funcdef.min_args
    return funcdef.min_args <= site_arg_count <= _max_args(funcdef)


# Called by visit_Call, rule_r2_wrong_arg_count. Inputs: funcdef. Returns str.
def _arity_text(funcdef) -> str:
    if funcdef.has_varargs:
        return f"at least {funcdef.min_args}"
    if funcdef.min_args == _max_args(funcdef):
        return f"{_max_args(funcdef)}"
    return f"{funcdef.min_args}-{_max_args(funcdef)}"


# Called by run_cross_file_rules. Inputs: table, resolver. Returns list[Finding].
def rule_r2_wrong_arg_count(table: SymbolTable,
                            resolver: ImportResolver | None = None,
                            ) -> list[Finding]:
    """R2: cross-file call with the wrong number of arguments.

    Only when the call can actually resolve to the definition it is
    checked against — otherwise the rule reports name collisions,
    not real errors. A call is checked only when:

    - the definition is top-level (not a method, not nested): a
      method named ``open`` or ``tell`` in one class is not the
      builtin ``open()`` or a walrus-bound file method called
      elsewhere, and a nested ``chalk`` factory is not the module's
      ``chalk``;
    - the callee is not a builtin / JS global (``open``, ``print``):
      a call to a builtin resolves to the builtin unless the file
      imports a project function of that name;
    - the callee is not bound locally at the call site (a parameter
      of the enclosing function, a walrus/assignment target): pytest
      fixtures (``httpbin``), callbacks passed as parameters
      (``func``) and walrus-bound methods (``tell``) are locals, not
      the module-level definition of the same name;
    - the defining file and the calling file are in the same
      connected component of the local-import graph (as R3): a call
      in ``src/`` cannot resolve to a same-named helper in an
      ``examples/`` program that nothing imports, and vice versa;
    - there is no same-file definition of the name (nested ones
      included): a bare call resolves to the local definition
      first, never to a same-named function in another file (a
      local ``const done = (value, isRejected) => ...`` is not the
      0-argument ``done`` in a sibling adapter). When the calling
      file imports the name from a specific project file, that
      file's definition is the one checked.

    Same-file mismatches are B3's job. Arity must be unambiguous
    (no *args/**kwargs, defaults handled via min/max args).
    """
    findings: list[Finding] = []
    files = list(table.files)
    component = _import_components(table, files, resolver=resolver)
    # {calling file: {binding name: defining file}} for names the
    # file imports from another project file — that definition, not
    # a same-named one elsewhere, is what the call resolves to.
    imported_from: dict[str, dict[str, tuple[str, str]]] = {}
    for file in files:
        for imp in table.imports.get(file, []):
            target = _resolved_local_target(file, imp, table, resolver, files)
            if target is None or target == file:
                continue
            for index, binding in enumerate(imp.names):
                original = imp.source_names[index] \
                    if index < len(imp.source_names) else binding
                imported_from.setdefault(file, {})[binding] = (
                    target, original)
    for file, sites in table.calls.items():
        for site in sites:
            if site.is_attribute or site.arg_count is None:
                continue
            if site.name in _JS_KEYWORDS:
                continue
            if site.name in _PYTHON_BUILTINS or site.name in _JS_GLOBALS:
                continue
            if site.locally_bound:
                continue
            imported = imported_from.get(file, {}).get(site.name)
            def_name = imported[1] if imported else site.name
            all_defs = table.functions.get(def_name, [])
            # Prefer the local definition: any same-file definition
            # that a bare call could resolve to (top-level or
            # nested, not a method) shadows every same-named
            # definition in other files.
            if any(d.file == file and not d.is_method for d in all_defs):
                continue  # same-file definition: B3 handles it
            defs = [
                d for d in all_defs
                if not d.is_method and not d.is_nested
            ]
            if not defs:
                continue
            source_file = imported[0] if imported else None
            if source_file is not None:
                reachable = [d for d in defs if d.file == source_file]
                if not reachable:
                    continue  # imported, but defined elsewhere/externally
            else:
                reachable = [
                    d for d in defs
                    if component.get(d.file, -1) == component.get(file, -2)
                ]
            if not reachable:
                continue  # no import path: cannot be this definition
            arities = {(d.min_args, _max_args(d), d.has_varargs) for d in reachable}
            if len(arities) != 1:
                continue  # several different definitions: ambiguous
            funcdef = reachable[0]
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


# Called by rule_r2_wrong_arg_count. Inputs: table, files, resolver. Returns dict[str, int].
def _import_components(table: SymbolTable, files: list[str],
                       resolver: ImportResolver | None = None) -> dict[str, int]:
    """Connected components of the project's local-import graph.

    Two files are in the same component when one imports the other
    (directly or through other project files). Files that never import
    each other — separate example programs, separate test files — are
    in different components, so a name defined in both cannot collide.
    Returns {file: component_id}.
    """
    if resolver is None:
        resolver = ImportResolver(files)
    file_set = set(files)
    neighbours: dict[str, set[str]] = {f: set() for f in files}
    for file in files:
        for imp in table.imports.get(file, []):
            target = _resolved_local_target(file, imp, table, resolver, files)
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


# Called by run_cross_file_rules. Inputs: table, resolver. Returns list[Finding].
def rule_r3_duplicate_definition(table: SymbolTable,
                                 resolver: ImportResolver | None = None,
                                 ) -> list[Finding]:
    """R3: the same top-level function is defined twice where the two
    definitions can actually collide — where one definition can hide
    the other at import time.

    A name repeated in different files is normal, not an error, when
    no importer can get the wrong one. So R3 only fires when the
    definitions are top-level (not methods, not nested functions),
    not dunder names, not ``@overload`` signatures, not in test files
    (pytest collects same-named tests per file, so they never hide
    each other), and an actual import brings the two definitions
    into one namespace under the same binding:
    - a direct, top-level (unguarded) local import from one defining
      file to the other BINDS THE NAME ITSELF in the importer's
      namespace: a Python star import (``from x import *`` brings in
      every public name of x, including this one, where the local
      definition then hides it or is hidden by it depending on
      order), or a JS/TS named/default import whose binding is the
      name (``import {formatDate}`` next to a local ``function
      formatDate`` is a duplicate declaration). Merely importing
      something else from the other file is NOT a collision, however
      importable the same-named definition is: intentional same-name
      public APIs in sibling modules (attr.converters.optional vs
      attr.validators.optional, where validators imports only
      default_if_none from converters; starlette's two send_result
      benchmark helpers, where neither imports the other) hide
      nothing — the old "could be imported into this namespace"
      hypothetical was false R3 in the round-3 audit. Neither
      definition may be decorated — a decorated definition (route
      handler, task, command) is consumed by its decorator's
      registry and reached qualified (``tasks.add.delay(...)``), or
    - some third file imports the name from both files (so it gets
      one and silently loses the other — real hiding whatever the
      definitions look like).

    A pair is NOT a collision when a Python file imports the name
    from the other by name and defines it itself — that is a
    deliberate wrapper or re-export (click's ``termui.getchar``
    lazily imports ``_termui_impl.getchar``; ``_compat`` imports
    ``_get_windows_console_stream`` on Windows and defines a fallback
    elsewhere). The wrapper import may be lazy or guarded; the hiding
    import must be top-level and unguarded. A star import is never
    a wrapper: it binds the name without naming it, which is
    exactly how one definition silently hides the other. A JS/TS
    re-export (``export {x} from ...``) binds no local name at all,
    so it is never a hiding import either.

    Speed (Phase 3): the old code compared every pair of defining
    files (C(k,2) per repeated name — 4.5M pairs for ``main`` in
    3,000 files) and scanned ALL importer entries per pair. This
    version unions the defining files instead: direct-import pairs
    and shared-importer groups are united in a union-find, and a
    file is "involved" exactly when its component has ≥2 members —
    the same set the pair loop produced (a file is involved iff it
    takes part in at least one counted pair). The shared-importer
    check is an inverted index — ``{name: {target: {importers}}}``
    — built once, so a pair check is a group lookup, never a scan.
    Same logic, same findings; seconds instead of 24 minutes.
    """
    findings: list[Finding] = []
    files = list(table.files)
    if resolver is None:
        resolver = ImportResolver(files)
    edges = _direct_import_edges(table, files, resolver=resolver)
    name_targets = _name_import_targets(table, files, unguarded_only=True,
                                        resolver=resolver)
    # Wrapper map: named imports only. A star import binds the name
    # without naming it — that is the hiding shape, never a wrapper
    # excuse — so star expansion is off here (it stays on for the
    # shared-importer map above: importing * from two files that
    # both define the name really does hide one).
    wrapper_targets = _name_import_targets(table, files, unguarded_only=False,
                                           resolver=resolver,
                                           expand_star=False)
    # What each direct import actually binds in the importer's
    # namespace: {(importer, target): (binding names, star?)}. The
    # direct-edge collision below requires the import to bind the
    # duplicated name itself, not merely to connect the files.
    binds: dict[tuple[str, str], tuple[set[str], bool]] = {}
    file_set = set(files)
    for importer in files:
        for imp in table.imports.get(importer, []):
            if imp.guarded or getattr(imp, "is_reexport", False):
                continue
            target = _resolved_local_target(
                importer, imp, table, resolver, files)
            if target is None or target not in file_set \
                    or target == importer:
                continue
            bound_names, star = binds.setdefault((importer, target),
                                                 (set(), False))
            bound_names.update(imp.names)
            # Python `from x import *` is recorded with no names at
            # all (the collector skips the "*" alias).
            if _is_python(importer) and not imp.names \
                    and not imp.source_names:
                star = True
            binds[(importer, target)] = (bound_names, star)
    # Inverted importer index: {name: {target file: {importer files}}}.
    importers_by_name: dict[str, dict[str, set[str]]] = {}
    for importer, per_name in name_targets.items():
        for name, targets in per_name.items():
            by_target = importers_by_name.setdefault(name, {})
            for target in targets:
                by_target.setdefault(target, set()).add(importer)
    # Direct-import adjacency (importer -> imported-from files), for
    # the union step below. Direction matters: only the definition
    # in the imported-FROM file can enter the importer's namespace.
    imports_from: dict[str, set[str]] = {}
    for importer, target in edges:
        imports_from.setdefault(importer, set()).add(target)
    for name, defs in sorted(table.functions.items()):
        if name.startswith("__") and name.endswith("__"):
            continue
        top_level = [
            d for d in defs
            if not d.is_method and not d.is_nested and not d.is_overload
            and not _is_test_file(d.file)
            and Path(d.file).name != "conftest.py"
        ]
        if len({d.file for d in top_level}) < 2:
            continue
        def_files = sorted({d.file for d in top_level})
        def_set = set(def_files)
        parent = {f: f for f in def_files}

        # Locate the representative of a connected group for the disjoint-set comparison.
        # Called by union, rule_r3_duplicate_definition. Inputs: x. Returns str.
        def find(x: str) -> str:
            root = x
            while parent[root] != root:
                root = parent[root]
            while parent[x] != root:
                parent[x], x = root, parent[x]
            return root

        # Join related definitions into one disjoint set instead of comparing unrelated pairs.
        # Called by rule_r3_duplicate_definition. Inputs: a, b. Returns None.
        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        # Called by wraps. Inputs: importer, target. Returns bool.
        def wraps_dir(importer: str, target: str) -> bool:
            # Python wrapper / re-export: the importer brings the
            # name in by name and defines it itself, deliberately.
            # In JS/TS the same shape is a duplicate declaration,
            # never a wrapper idiom, so it does not excuse the pair.
            if _is_js(importer):
                return False
            return target in wrapper_targets.get(importer, {}).get(
                name, set())

        # Called by rule_r3_duplicate_definition. Inputs: a, b. Returns bool.
        def wraps(a: str, b: str) -> bool:
            return wraps_dir(a, b) or wraps_dir(b, a)

        defs_by_file: dict[str, list] = {}
        for d in top_level:
            defs_by_file.setdefault(d.file, []).append(d)

        # Called by rule_r3_duplicate_definition. Inputs: def_file. Returns bool.
        def importable(def_file: str) -> bool:
            """Can this file's definition of *name* be brought into
            another file's namespace by an import? A module-private
            definition cannot: a non-exported JS/TS function, or a
            Python underscore-private helper that is not in
            ``__all__`` and that nobody imports by name. (If some
            file DOES import the name from here, it is importable
            in fact, whatever the convention says.)"""
            if importers_by_name.get(name, {}).get(def_file):
                return True
            if _is_js(def_file):
                return name in table.exported_by_file.get(def_file, set())
            if name.startswith("_"):
                return name in table.dunder_all_by_file.get(def_file, set())
            return True

        # Called by rule_r3_duplicate_definition. Inputs: def_file. Returns bool.
        def undecorated(def_file: str) -> bool:
            return any(not d.decorated for d in defs_by_file[def_file])

        # Direct, top-level local imports between defining files.
        # The pair collides only when the import actually binds the
        # duplicated name in the importer's namespace (a star import
        # of a public name, or a JS/TS import whose binding is the
        # name) — importing something else from the other file
        # connects the modules but hides nothing, however importable
        # the same-named definition is. Neither definition may be a
        # decorated registry entry (route / task / command).
        for importer in def_files:
            for target in imports_from.get(importer, ()):
                if target not in def_set or target == importer:
                    continue
                if wraps(importer, target):
                    continue
                bound_names, star = binds.get((importer, target),
                                              (set(), False))
                star_binds = star and not (
                    name.startswith("_")
                    and name not in table.dunder_all_by_file.get(
                        target, set()))
                if name not in bound_names and not star_binds:
                    continue
                if not importable(target):
                    continue
                if not (undecorated(importer) and undecorated(target)):
                    continue
                union(importer, target)
        # Shared importers: group the defining files each importer
        # imports the name from, and union each group (minus wrappers).
        # A group is the set of targets one importer file imports the
        # name from — in practice a handful of files (one import
        # statement names one module), never the C(k,2) pair loop.
        groups: dict[str, list[str]] = {}
        for target in def_files:
            for importer in importers_by_name.get(name, {}).get(target, ()):
                groups.setdefault(importer, []).append(target)
        for group in groups.values():
            if len(group) < 2:
                continue
            for i, file_a in enumerate(group):
                for file_b in group[i + 1:]:
                    if not wraps(file_a, file_b):
                        union(file_a, file_b)
        component_sizes: dict[str, int] = {}
        for f in def_files:
            component_sizes[find(f)] = component_sizes.get(find(f), 0) + 1
        involved = {f for f in def_files if component_sizes[find(f)] >= 2}
        if len(involved) < 2:
            continue
        ordered = sorted(
            (d for d in top_level if d.file in involved),
            key=lambda d: (d.file, d.line),
        )
        files_involved = sorted(involved)
        for extra in ordered[1:]:
            findings.append(_finding(
                "R3", "warning", "Medium", extra.file, extra.line,
                f"Function '{name}' is defined in more than one file "
                f"and an import brings the definitions into one "
                f"namespace under the same name: "
                f"{', '.join(files_involved)}. One definition shadows "
                f"the other at import time.",
                fix=f"Keep one definition of '{name}' and import it "
                    f"where it is needed.",
            ))
    return findings


# Called by _direct_import_pairs, rule_r3_duplicate_definition. Inputs: table, files, resolver.
# Returns set[tuple[str, str]].
def _direct_import_edges(table: SymbolTable,
                         files: list[str],
                         resolver: ImportResolver | None = None,
                         ) -> set[tuple[str, str]]:
    """Directed (importer, imported-from) pairs for direct,
    top-level (unguarded) local imports. A guarded import
    (``TYPE_CHECKING``, a function body, an ``if`` branch) does not
    bind a name at module scope, so it cannot hide a definition.
    A JS/TS re-export binds no local name either, so it is not a
    hiding edge (it still counts in the general import graph)."""
    if resolver is None:
        resolver = ImportResolver(files)
    file_set = set(files)
    edges: set[tuple[str, str]] = set()
    for file in files:
        for imp in table.imports.get(file, []):
            if imp.guarded or getattr(imp, "is_reexport", False):
                continue
            target = _resolved_local_target(file, imp, table, resolver, files)
            if target is not None and target in file_set and target != file:
                edges.add((file, target))
    return edges


def _direct_import_pairs(table: SymbolTable,
                         files: list[str],
                         resolver: ImportResolver | None = None,
                         ) -> set[frozenset]:
    """Undirected version of _direct_import_edges."""
    return {
        frozenset(edge)
        for edge in _direct_import_edges(table, files, resolver=resolver)
    }


# Called by rule_r3_duplicate_definition. Inputs: table, files, unguarded_only, resolver,
# expand_star. Returns dict[str, dict[str, set[str]]].
def _name_import_targets(table: SymbolTable, files: list[str],
                         unguarded_only: bool,
                         resolver: ImportResolver | None = None,
                         expand_star: bool = True,
                         ) -> dict[str, dict[str, set[str]]]:
    """``{file: {name: {target files}}}`` for imports that bring
    ``name`` into ``file`` from another project file.

    Named imports use the pre-``as`` source name; a Python
    ``from x import *`` brings in every top-level function of the
    target file (unless *expand_star* is off — the R3 wrapper map,
    where a star import must not excuse a collision it causes).
    With ``unguarded_only`` the map holds only top-level imports
    (the ones that can hide a definition); without it, every import
    counts (the wrapper map — a lazy wrapper import is guarded by
    nature). JS/TS re-exports bring no name into the file and never
    count.
    """
    if resolver is None:
        resolver = ImportResolver(files)
    file_set = set(files)
    targets: dict[str, dict[str, set[str]]] = {}
    for file in files:
        for imp in table.imports.get(file, []):
            if unguarded_only and imp.guarded:
                continue
            if getattr(imp, "is_reexport", False):
                continue
            target = _resolved_local_target(file, imp, table, resolver, files)
            if target is None or target not in file_set or target == file:
                continue
            names = list(getattr(imp, "source_names", []) or [])
            if expand_star and not names and not imp.names \
                    and _is_python(file):
                # ``from x import *``: every top-level function of the
                # target file is brought in.
                names = [
                    d.name for defs in table.functions.values()
                    for d in defs
                    if d.file == target and not d.is_method
                    and not d.is_nested
                ]
            for imported in names:
                targets.setdefault(file, {}).setdefault(
                    imported, set()).add(target)
    return targets


# Called by run_cross_file_rules. Inputs: table, resolver. Returns list[Finding].
def rule_r4_circular_import(table: SymbolTable,
                            resolver: ImportResolver | None = None,
                            ) -> list[Finding]:
    """R4: the import graph has a cycle (Python only).

    Only top-level, unguarded imports form the graph. A guarded
    import — inside ``if TYPE_CHECKING:`` (erased at runtime), inside
    a function (deferred until the function runs), or inside ``if`` /
    ``try`` — cannot deadlock the import, so a cycle that exists only
    through guarded imports is not reported (requests' and click's
    ``_types`` / ``types`` cycles all run through TYPE_CHECKING
    imports). One finding per distinct cycle, reported on the first
    file of the cycle at the line of the import that closes the loop.

    Iterative DFS (Phase 3, Hot Fix 2): the old recursive ``visit()``
    raised RecursionError on any import chain deeper than ~1,000
    files — and, because the rules ran in one unguarded block, that
    discarded every own-rule finding in the scan. The explicit stack
    below visits neighbours in exactly the same order, normalises
    cycles the same way (rotation to the smallest file), and reports
    the same file / line per cycle — it just cannot run out of stack.
    """
    files = [f for f in table.files if _is_python(f)]
    file_set = set(files)
    if resolver is None:
        resolver = ImportResolver(files)
    graph: dict[str, list[tuple[str, int]]] = {f: [] for f in files}
    for file in files:
        for imp in table.imports.get(file, []):
            if not imp.is_local or imp.guarded:
                continue
            target = _resolve_local_import(file, imp, table, files,
                                           resolver=resolver)
            if target is not None and target in file_set and target != file:
                graph[file].append((target, imp.line))
    findings: list[Finding] = []
    seen_cycles: set[tuple[str, ...]] = set()
    visited: set[str] = set()
    for start in files:
        if start in visited:
            continue
        # Explicit stack: each frame is (node, next-neighbour-index).
        # ``visiting`` is the current DFS path (same order as the
        # recursive version's list); ``pos`` maps a node on the path
        # to its index, so the back-edge test is O(1) instead of a
        # list scan.
        visiting: list[str] = [start]
        pos: dict[str, int] = {start: 0}
        stack: list[list] = [[start, 0]]
        while stack:
            frame = stack[-1]
            node, idx = frame[0], frame[1]
            neighbours = graph.get(node, [])
            if idx < len(neighbours):
                frame[1] = idx + 1
                target, line = neighbours[idx]
                if target in pos:
                    cycle = tuple(visiting[pos[target]:])
                    # Normalise rotation so the same cycle is found once.
                    first = cycle.index(min(cycle))
                    norm = cycle[first:] + cycle[:first]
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
                    visiting.append(target)
                    pos[target] = len(visiting) - 1
                    stack.append([target, 0])
            else:
                stack.pop()
                visiting.pop()
                del pos[node]
                visited.add(node)
    return findings


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
def rule_r5_dead_function(table: SymbolTable) -> list[Finding]:
    """R5: a top-level function defined in the project is never called
    anywhere — and is not part of the project's public surface.

    Only top-level functions are checked: a method belongs to its
    class, and its callers may be outside the project. A function is
    NOT dead when it is:
    - decorated (framework / CLI entry points such as @click.command),
    - imported by name from another file of the project (public API),
      including under an alias (``from x import f as g`` still uses
      ``f``),
    - listed in a module-level ``__all__``,
    - an entry-point name (main, setup, ...), a test function, a
      dunder name, or exported from a JS/TS module,
    - defined in a test file, or in vendored third-party code
      (a ``vendor/`` directory),
    - loaded anywhere without being called: passed as a callback
      (``callback=validate_count``), stored in a dict
      (``"stderr": get_binary_stderr``), assigned to a variable,
      used as a default parameter value
      (``function f(cb = helper)``), put in an array, exported, or
      read as ``module.func`` — a reference is a use, not just a call.

    Severity is Low, not Medium: after the checks above, what is
    left is mostly a library's public API that no code inside the
    project itself happens to call (``requests.utils`` helpers,
    ``bottle.cookie_encode``). The rule can only see calls inside
    the project; it cannot tell "public API for downstream users"
    from "dead code", so the finding says so and must be checked
    by a human before anything is removed.
    """
    used: set[str] = set()
    for sites in table.calls.values():
        for site in sites:
            used.add(site.name)
    used |= table.name_uses
    imported_anywhere: set[str] = set()
    for imports in table.imports.values():
        for imp in imports:
            imported_anywhere.update(imp.names)
    findings: list[Finding] = []
    for name, defs in sorted(table.functions.items()):
        if name in used:
            continue
        if name in _ENTRY_POINT_NAMES or name.startswith("test_"):
            continue
        if name.startswith("__") and name.endswith("__"):
            continue
        if name in table.exported_functions:
            continue
        if name in imported_anywhere:
            continue
        if name in table.imported_original_names:
            continue
        if name in table.dunder_all:
            continue
        for funcdef in defs:
            if funcdef.is_method or funcdef.is_nested or funcdef.decorated:
                continue
            if funcdef.is_overload:
                # A TS ambient/overload signature (declare function
                # ...) has no body to be dead; the implementation
                # or the platform provides it.
                continue
            if Path(funcdef.file).name.startswith("test_") or funcdef.file.endswith("_test.py"):
                continue
            if _is_test_file(funcdef.file):
                continue
            if "vendor" in Path(funcdef.file).parts:
                continue
            findings.append(_finding(
                "R5", "warning", "Low", funcdef.file, funcdef.line,
                f"Function '{name}' is never called anywhere in the "
                f"project (dead code — or public API for downstream "
                f"users; check before removing).",
                fix=f"Remove '{name}' if it is no longer needed, or call "
                    f"it from the code that should use it.",
            ))
    return findings


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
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


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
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


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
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


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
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


# Called by run_cross_file_rules. Inputs: table. Returns list[Finding].
def rule_r10_old_api_version(table: SymbolTable) -> list[Finding]:
    """R10: code consumes an external API through a /v1/ URL.

    Only an absolute URL (scheme + host) with a /v1/ path segment
    counts — that is a call to somebody's versioned API. A relative
    path ('/api/v1', '/v1') is the project's own route definition,
    a request to its own app, or test data; claiming an invented
    v1 sunset for it was false (express's multi-router example,
    axios's buildFullPath test data — 2026-12-12 medium/low
    audit). Collection already filters to absolute URLs on real
    hosts (symbol_table.is_old_api_url: example.com / testserver /
    localhost and other reserved hosts never count — round-3
    audit); the check is repeated here so a cached record from
    before that fix cannot revive the finding.

    Non-production context (test / fixture / example / docs) drops
    the finding entirely instead of the usual Low cap: R10's claim
    is "this code calls a retiring v1 API", and a /v1/ URL in test
    code is fixture data, a reproduced third-party payload, or the
    app's own route under test — the claim is false there by
    construction, at any severity (starlette's Okta cookie fixture
    and testserver base_url, got's example.com URL-joining tests —
    round-3 audit, honest severity None). A real absolute /v1/ URL
    in production code still fires at Medium.
    """
    findings: list[Finding] = []
    for use in table.api_uses:
        if not is_old_api_url(use.url):
            continue
        if path_context(use.file) is not None:
            continue
        findings.append(_finding(
            "R10", "future-error", "Medium", use.file, use.line,
            f"Old API version in URL: {use.url!r}. This calls the v1 "
            f"API; check for a v2 replacement before v1 is retired.",
            fix="Change the URL from /v1/ to /v2/, if the API offers v2.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Basic single-file rules B1-B6 (Python AST)
# ---------------------------------------------------------------------------


# Used by rule_b1_b2_b3_b5_b6.
class _ScopeChecker(ast.NodeVisitor):
    """Check one Python file's scopes for B1, B2, B3, B5, B6."""

    # Inputs: file, table. Returns None. Updates instance state.
    def __init__(self, file: str, table: SymbolTable):
        self.file = file
        self.table = table
        self.findings: list[Finding] = []
        self.zero_vars: set[str] = set()  # names assigned literal 0 here
        # Scope stack: each scope is a set of defined names.
        self.scopes: list[set[str]] = [set(_PYTHON_BUILTINS)]
        # Definitions per scope, for B2 (function/class names only):
        # name -> (first line, conditional-branch tag, used-since-def,
        # first-def-was-decorated). Two definitions of the same name in
        # DIFFERENT branches of an if/elif/else or try/except
        # (platform code, ``if filters:`` / ``elif:``) are alternatives,
        # not duplicates. A repeat in the SAME branch is only a problem
        # when the earlier definition was never used between the two
        # (test code redefines a throwaway helper after each use, and
        # a decorated definition — a route/command handler — is
        # consumed by its decorator at definition time, so rebinding
        # the name afterwards loses nothing).
        self.scope_defs: list[dict[str, tuple[int, tuple, bool, bool]]] = [{}]
        # Conditional-branch tag stack, e.g. [("if", <id>), ("else", <id>)].
        self._branch: list[tuple] = []
        # >0 while visiting a class body: a function defined directly
        # in one is a method, and Python gives every method that
        # references it (or zero-arg super()) an implicit __class__
        # cell — `return __class__` in a method is defined, not a
        # B1 (attrs' test_slots.py, round-3 audit).
        self._class_depth = 0

    # -- scope helpers ------------------------------------------------------
    # Bind this name only in the active lexical frame.
    # Called by _add_def, visit_For. Inputs: name. Returns None.
    def _define(self, name: str):
        self.scopes[-1].add(name)

    # Search from the innermost frame outward so a local binding shadows an outer one.
    # Called by visit_Name. Inputs: name. Returns bool.
    def _is_defined(self, name: str) -> bool:
        return any(name in scope for scope in reversed(self.scopes))

    # Open matching name and definition frames so shadowing does not overwrite the parent.
    # Called by visit_Lambda, visit_ClassDef. Returns None.
    def _push_scope(self):
        self.scopes.append(set())
        self.scope_defs.append({})

    # Discard both frames together to restore the enclosing definition history.
    # Called by visit_Lambda, visit_ClassDef. Returns None.
    def _pop_scope(self):
        self.scopes.pop()
        self.scope_defs.pop()

    # Called by visit_Name, visit_Call. Inputs: name. Returns None.
    def _mark_used(self, name: str):
        """Record that *name* was loaded: the innermost scope that
        defines it counts its current definition as used (B2)."""
        for defs in reversed(self.scope_defs):
            record = defs.get(name)
            if record is not None:
                defs[name] = (record[0], record[1], True, record[3])
                return

    # Compare live definitions in the same branch before recording the new binding for B2.
    # Called by visit_ClassDef, visit_FunctionDef. Inputs: node, name. Returns None. Updates
    # instance state.
    def _add_def(self, node, name: str):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and _has_overload_decorator(node):
            # @typing.overload variants are intentional repeats of the
            # same name with different signatures; not duplicates.
            self._define(name)
            return
        if name == "_":
            # `_` is the conventional throwaway name (route handlers,
            # unused callbacks); redefining it loses nothing.
            self._define(name)
            return
        seen = self.scope_defs[-1].get(name)
        branch = tuple(self._branch)
        decorated = bool(getattr(node, "decorator_list", []))
        if seen is not None and seen[1] == branch:
            if not seen[2] and not seen[3]:
                self.findings.append(_finding(
                    "B2", "warning", "Medium", self.file, node.lineno,
                    f"'{name}' is defined twice in the same scope "
                    f"(first at line {seen[0]}).",
                    fix=f"Rename one of the '{name}' definitions.",
                ))
        # (Re)record this definition, so any third definition is
        # judged against this one, not the first.
        self.scope_defs[-1][name] = (node.lineno, branch, False, decorated)
        self._define(name)

    # -- generic visiting ---------------------------------------------------
    # Use the AST context to distinguish a reference from a binding.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            # A real read consumes the earlier definition. A later redefinition need not mean that
            # the original was lost.
            self._mark_used(node.id)
            # B1 checks name visibility. An assignment can still have an incompatible annotated
            # type.
            if not self._is_defined(node.id):
                self.findings.append(_finding(
                    "B1", "error", "High", self.file, node.lineno,
                    f"Variable '{node.id}' is used here but is never "
                    f"defined in this file.",
                    fix=f"Define '{node.id}' before using it, or import it.",
                    col=node.col_offset,
                ))

    # Read the right side before binding its targets so a later definition cannot justify an
    # earlier use.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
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
                    # B6 tracks a literal zero as a warning heuristic. This is not a general
                    # constant-propagation pass.
                    self.zero_vars.add(name)
        for target in node.targets:
            for name in _assign_target_names(target):
                self._define(name)

    # Separate the annotated binding from its optional value. The annotation does not enforce a
    # runtime type here.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self.visit(node.value)
        for name in _assign_target_names(node.target):
            self._define(name)

    # Track the value and the target binding for a read-modify-write expression.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_AugAssign(self, node: ast.AugAssign):
        self.visit(node.value)
        for name in _assign_target_names(node.target):
            self._define(name)

    # Make a walrus binding visible to subsequent expressions in this scope.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_NamedExpr(self, node: ast.NamedExpr):
        self.visit(node.value)
        self._define(node.target.id)

    # Keep parameters and local definitions inside the function scope while exposing the function
    # name to its parent.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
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
        if self._class_depth > 0:
            # Method: the implicit __class__ cell (see __init__).
            # Nested functions/lambdas inside close over it through
            # the scope stack; a plain function or module-level use
            # still fires B1, as it should (NameError at runtime).
            self._define("__class__")
        for arg in (
            node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        ):
            self._define(arg.arg)
        if node.args.vararg is not None:
            self._define(node.args.vararg.arg)
        if node.args.kwarg is not None:
            self._define(node.args.kwarg.arg)
        # Names bound anywhere in this function (including after a
        # nested definition that uses them) count as defined from the
        # start: a closure only runs after the enclosing function has
        # finished assigning them.
        for name in _bound_names_in_block(node.body):
            self._define(name)
        self._check_block(node.body)
        self._pop_scope()

    visit_AsyncFunctionDef = visit_FunctionDef

    # Separate class-level definitions from module names and method locals.
    # Called by ast.NodeVisitor. Inputs: node. Returns None. Updates instance state.
    def visit_ClassDef(self, node: ast.ClassDef):
        self._add_def(node, node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        self._push_scope()
        self._class_depth += 1
        try:
            self._check_block(node.body)
        finally:
            self._class_depth -= 1
        self._pop_scope()

    # Record names introduced by patterns before inspecting the corresponding case bodies.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Match(self, node: ast.Match):
        # Capture patterns bind names in the enclosing scope (see
        # _pattern_capture_names); the pattern's value/class/key
        # expressions are loads and are visited, the capture names
        # themselves are plain strings in the AST, never loads.
        self.visit(node.subject)
        for case in node.cases:
            for sub in ast.walk(case.pattern):
                if isinstance(sub, ast.MatchValue):
                    self.visit(sub.value)
                elif isinstance(sub, ast.MatchClass):
                    self.visit(sub.cls)
                elif isinstance(sub, ast.MatchMapping):
                    for key in sub.keys:
                        if key is not None:
                            self.visit(key)
            for name in _pattern_capture_names(case.pattern):
                self._define(name)
            if case.guard is not None:
                self.visit(case.guard)
            self._check_block(case.body)

    # Limit parameter bindings to the anonymous function body.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Lambda(self, node: ast.Lambda):
        self._push_scope()
        for arg in node.args.args + node.args.kwonlyargs:
            self._define(arg.arg)
        if node.args.vararg is not None:
            self._define(node.args.vararg.arg)
        if node.args.kwarg is not None:
            self._define(node.args.kwarg.arg)
        self.visit(node.body)
        self._pop_scope()

    # Keep conditional alternatives distinct when recording bindings and references.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_If(self, node: ast.If):
        # Each branch gets its own B2 tag: definitions in different
        # branches are alternatives, not duplicates. _check_block also
        # gives each branch its own unreachable-code (B5) tracking.
        self.visit(node.test)
        self._branch.append(("if", id(node)))
        self._check_block(node.body)
        self._branch.pop()
        self._branch.append(("else", id(node)))
        self._check_block(node.orelse)
        self._branch.pop()

    # Distinguish guarded code from its fallback handlers when resolving definitions.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Try(self, node: ast.Try | ast.TryStar):
        self._branch.append(("try", id(node)))
        self._check_block(node.body)
        self._branch.pop()
        for index, handler in enumerate(node.handlers):
            self._branch.append(("except", id(node), index))
            self.visit(handler)
            self._branch.pop()
        self._branch.append(("else", id(node)))
        self._check_block(node.orelse)
        self._branch.pop()
        self._branch.append(("finally", id(node)))
        self._check_block(node.finalbody)
        self._branch.pop()

    visit_TryStar = visit_Try

    # Confine generator target names to the comprehension so they do not leak into the next
    # statement.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_ListComp(self, node):
        self._visit_comprehension(node)

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    # Called by visit_ListComp. Inputs: node. Returns None.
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

    # Use the iterable and target separately so the loop body sees its iteration variables.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_For(self, node: ast.For | ast.AsyncFor):
        self.visit(node.iter)
        for name in _assign_target_names(node.target):
            self._define(name)
        self._check_block(node.body)
        self._check_block(node.orelse)

    visit_AsyncFor = visit_For

    # Bind context manager aliases for the body that consumes them.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_With(self, node: ast.With | ast.AsyncWith):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _assign_target_names(item.optional_vars):
                    self._define(name)
        self._check_block(node.body)

    visit_AsyncWith = visit_With

    # Account for the optional exception alias in its handler.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.name:
            self._define(node.name)
        self.generic_visit(node)

    # Record the visible alias separately from the module being imported.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self._define(alias.asname or alias.name.split(".")[0])

    # Resolve the locally visible name even when the imported symbol was renamed.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            if alias.name != "*":
                self._define(alias.asname or alias.name)

    # Called by visit_Call. Inputs: name, line. Returns bool.
    def _call_is_locally_bound(self, name: str, line: int) -> bool:
        """True when the collector recorded a call to *name* on *line*
        as resolving to a local binding (parameter / assignment /
        walrus) of its enclosing function, not to a file-level
        definition (B3, same rule as R2's locally_bound)."""
        for site in self.table.calls.get(self.file, []):
            if site.line == line and site.name == name and site.locally_bound:
                return True
        return False

    # Use the callee form and its arguments to distinguish a direct call from a method or dynamic
    # dispatch.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
    def visit_Call(self, node: ast.Call):
        # B3: same-file wrong argument count (definition in this file).
        func = node.func
        if isinstance(func, ast.Name):
            # A call loads the callee name (B2's used-since-def check).
            self._mark_used(func.id)
            # B3 only checks a call against a TOP-LEVEL definition in
            # this file. A builtin (set(), open()), an imported name
            # (shell_complete imported from .shell_completion), a
            # parameter/local of the enclosing function (callback), or
            # a method/nested definition of the same name is a
            # different binding — the old code checked all of them
            # (the same class of bug as R2 before the round-2 fix).
            check_b3 = (
                func.id not in _PYTHON_BUILTINS
                and func.id not in _imported_names(self.table, self.file)
                and not self._call_is_locally_bound(func.id, node.lineno)
            )
            defs = [d for d in self.table.functions.get(func.id, [])
                    if d.file == self.file and not d.is_method
                    and not d.is_nested] if check_b3 else []
            arg_count: int | None = None
            ambiguous = any(isinstance(a, ast.Starred) for a in node.args) or any(
                kw.arg is None for kw in node.keywords
            )
            if not ambiguous:
                arg_count = len(node.args) + len(node.keywords)
            if defs and arg_count is not None:
                arities = {(d.min_args, _max_args(d), d.has_varargs) for d in defs}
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

    # Inspect the divisor for B6 without evaluating the expression. Python already encoded
    # precedence in the AST.
    # Called by ast.NodeVisitor. Inputs: node. Returns None.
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
            if is_zero and not _is_test_file(self.file):
                self.findings.append(_finding(
                    "B6", "warning", "Medium", self.file, node.lineno,
                    "Possible division by zero: the divisor here is 0.",
                    fix="Check that the divisor is not 0 before dividing.",
                    col=node.col_offset,
                ))
        self.generic_visit(node)

    # Called by visit_If, visit_Try. Inputs: stmts. Returns None.
    def _check_block(self, stmts: list[ast.stmt]):
        """Visit a statement list; flag statements after a terminator (B5)."""
        terminated = False
        for stmt in stmts:
            if terminated:
                if isinstance(stmt, ast.Expr) and isinstance(
                    stmt.value, (ast.Yield, ast.YieldFrom)
                ):
                    # A bare `yield` after a return/raise never runs,
                    # but its presence is what makes the function a
                    # generator — the standard idiom, not dead code.
                    self.visit(stmt)
                    continue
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


# Called by visit_For, visit_With. Inputs: node. Returns list[str].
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


# Called by run_per_file_rules. Inputs: root, files, table, context. Returns list[Finding].
def rule_b1_b2_b3_b5_b6(root: Path, files: list[str],
                      table: SymbolTable, context=None) -> list[Finding]:
    """B1/B2/B3/B5/B6: single-file checks on each Python file's AST.

    With *context* (the shared scan context, Phase 5) the stored
    tree is used — the file is NOT re-read or re-parsed (this was
    the third parse of every Python file).
    """
    findings: list[Finding] = []
    for rel in files:
        if not _is_python(rel):
            continue
        if context is not None:
            tree = context.tree(rel)
        else:
            text = _read_text(root, rel)
            tree, _error = parse_python(rel, text)
        if tree is None:
            continue  # syntax error already reported as SYNTAX
        checker = _ScopeChecker(rel, table)
        # Module scope: collect every name bound anywhere at module
        # level first (including imports inside `if TYPE_CHECKING:`
        # and definitions in conditional branches), so a name used
        # before its later definition is not flagged.
        for name in _bound_names_in_block(tree.body):
            checker._define(name)
        checker._check_block(tree.body)
        findings.extend(checker.findings)
    return findings


# ---------------------------------------------------------------------------
# B4: missing import / module
# ---------------------------------------------------------------------------


# Called by run_cross_file_rules. Inputs: table, resolver. Returns list[Finding].
def rule_b4_missing_import(table: SymbolTable,
                           resolver: ImportResolver | None = None,
                           ) -> list[Finding]:
    """B4: an imported local file does not exist in the project.

    Only unconditional top-level imports are checked. An import is
    NOT flagged when it is guarded — inside ``try`` / ``except``,
    inside an ``if`` (``if TYPE_CHECKING:``, version checks, server
    choice), or inside a function or method body (lazy import, e.g.
    a server adapter that is only loaded when that server is chosen).
    Stdlib modules, modules installed in this environment, files that
    exist in the project, and modules whose dotted path matches a
    project file by suffix (``complex.cli`` -> ``.../complex/cli.py``)
    are fine. So are packages the project declares in a dependency
    manifest (pyproject.toml incl. optional / dependency-group deps
    and nested example manifests, requirements*.txt, Pipfile,
    setup.cfg, lockfiles — see symbol_table's manifest parsing):
    declaring a package is how it gets installed, so it is not a
    missing module. Import-name/package-name mismatches (PIL for
    pillow, yaml for pyyaml) and known transitive deps (sniffio via
    anyio) are honoured. Relative imports are resolved against the
    importing file's folder. A truly undeclared, uninstalled import
    still fires.

    Speed (Phase 3, Hot Fix 3): the old code scanned every file per
    import (``any(... for f in file_set)`` — O(imports x files)) and
    called ``importlib.util.find_spec(top)`` per import, uncached.
    This version precomputes the set of every suffix of every ``.py``
    stem once (so the suffix check is a set lookup) and caches
    ``find_spec`` per top-level module. Same finding set.
    """
    findings: list[Finding] = []
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    # Import names satisfied by the project's declared dependencies
    # (manifests parsed into the table; see declared_import_names).
    declared_imports = _declared_import_names(
        getattr(table, "declared_dependencies", set()) or set())
    # Existence is judged against every file on disk, vendored files
    # included: a module that exists in the working copy (e.g. fmt's
    # vendored support/docopt.py) is not missing just because no
    # rule runs on it. ``all_files`` defaults to ``files``.
    file_set = set(table.all_files) if table.all_files else set(table.files)
    resolve_files = table.all_files or table.files
    # B4 resolves relative imports against resolve_files (vendored
    # files included), which is a different list from the rule-run
    # files a shared resolver is built from — reuse the passed
    # resolver only when it was built from exactly this list.
    resolve_posix = [Path(f).as_posix() for f in resolve_files]
    if resolver is None or set(resolver.files) != set(resolve_posix):
        resolver = ImportResolver(resolve_posix)
    # Suffix set of every .py stem: {"cli", "complex/cli", ...} — the
    # old ``any(f == stem.py or f.endswith('/' + stem.py) ...)`` scan,
    # as a set lookup (a stem matches iff it is a suffix of some file
    # stem, which is exactly what the endswith checks tested).
    module_stems: set[str] = set()
    for f in file_set:
        if f.endswith(".py"):
            stem = f[:-3]
            parts = stem.split("/")
            for i in range(len(parts)):
                module_stems.add("/".join(parts[i:]))
    spec_cache: dict[str, bool] = {}

    # Consult module discovery for B4 without importing the project under analysis.
    # Called by rule_b4_missing_import. Inputs: top. Returns bool.
    def _spec_exists(top: str) -> bool:
        if top not in spec_cache:
            try:
                spec_cache[top] = importlib.util.find_spec(top) is not None
            except Exception:
                spec_cache[top] = False
        return spec_cache[top]

    for file, imports in table.imports.items():
        if not _is_python(file):
            continue
        file_name = Path(file).name
        file_parts = Path(file).parts
        for imp in imports:
            if imp.guarded:
                continue
            top = imp.module.split(".")[0] if imp.module else ""
            # setup.py runs with setuptools by definition: the build
            # backend provides it, so it is never a missing module
            # in the project (requests' setup.py imports setuptools).
            if file_name == "setup.py" and top == "setuptools":
                continue
            # A Sphinx docs config (docs/conf.py) imports its theme
            # package, which is an optional docs-only dependency, not
            # part of the project (click's pallets_sphinx_themes).
            if file_name == "conf.py" and any(
                part in {"docs", "doc", "documentation"}
                for part in file_parts
            ):
                continue
            if imp.module.startswith("."):
                # Relative imports are marked is_local whether or not
                # they resolve, so they must be checked before the
                # is_local skip below (otherwise a bad relative import
                # could never be flagged).
                target = _resolve_local_import(file, imp, table,
                                               resolve_files,
                                               resolver=resolver)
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
            if _normalize_package_name(top) in declared_imports:
                continue  # declared in a manifest: installed, not missing
            # A dotted path that matches a project file by suffix is a
            # package import that works when its parent is on sys.path:
            # 'complex.cli' -> 'examples/complex/complex/cli.py',
            # 'testserver.server' -> 'tests/testserver/server.py'.
            stem = imp.module.replace(".", "/")
            if stem in module_stems or f"{stem}/__init__" in module_stems:
                continue
            if not _spec_exists(top):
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


# Called by run_all. Inputs: root, files, table, profiler, context, rule_errors, sink. Returns
# list[Finding].
def run_per_file_rules(root: str | Path, files, table: SymbolTable,
                       profiler=None, context=None,
                       rule_errors=None, sink=None) -> list[Finding]:
    """SYNTAX + B1/B2/B3/B5/B6 only — the rules that depend on one file.

    These are the cacheable own rules (Phase 4): with the finished
    whole-project table assembled, a file's SYNTAX / B findings are
    a pure function of that file's content (+ config / versions),
    so they can be stored per file and reused. The caller passes
    *files* = only the files to (re)analyse; the returned findings
    carry those files only. ``rule_errors`` (optional list) collects
    ``(stage_name, exception)`` per rule, as in :func:`run_all`.

    *sink* (Phase 10, optional): a callable taking one rule's
    findings list. When given, each rule's findings are passed to
    the sink as they are produced (so the scanner can stream them
    to SQLite instead of holding every finding in RAM) and the
    return value is empty. Without a sink the findings are
    returned as before.
    """
    root = Path(root)
    rel_files = [Path(f).as_posix() for f in files]
    findings: list[Finding] = []
    if rule_errors is None:
        rule_errors = []
    resolver = ImportResolver(rel_files)

    # Isolate one rule’s duration and exceptions so other diagnostics survive a failed rule.
    # Called by run_per_file_rules, run_cross_file_rules. Inputs: name, fn.
    def _timed(name, fn):
        if profiler is None:
            try:
                out = fn()
            except Exception as exc:
                rule_errors.append((name, exc))
                return []
        else:
            with profiler.stage(name) as st:
                try:
                    out = fn()
                except Exception as exc:
                    st.status = "error"
                    st.meta["error"] = f"{type(exc).__name__}: {exc}"
                    rule_errors.append((name, exc))
                    return []
                st.findings = len(out)
        if sink is not None:
            sink(out)
            return []
        return out

    findings.extend(_timed(
        "rule_syntax", lambda: rule_syntax(root, rel_files, context=context)))
    findings.extend(_timed(
        "rule_b1_b2_b3_b5_b6",
        lambda: rule_b1_b2_b3_b5_b6(root, rel_files, table, context=context)))
    return findings


# Called by run_all. Inputs: table, profiler, rule_errors, sink. Returns list[Finding].
def run_cross_file_rules(table: SymbolTable, profiler=None,
                         rule_errors=None, sink=None) -> list[Finding]:
    """R1–R10 + B4 — the rules that depend on the whole project.

    These ALWAYS re-run, even on a warm / incremental scan (Phase 4
    + Phase 11): their inputs change whenever any file changes, and
    they are cheap after the Phase 3 fixes (R3 0.9 s on 3,033 files,
    11 s on 10,101). Never cached, never narrowed to a subset of
    files — narrowing them silently would break parity with a full
    scan. ``rule_errors`` (optional list) collects
    ``(stage_name, exception)`` per rule, as in :func:`run_all`.

    *sink* (Phase 10, optional): as in :func:`run_per_file_rules`
    — each rule's findings stream to the sink as produced (R3 alone
    is 20k findings with ~100 MB of messages on synth-huge; holding
    them all plus every other rule's findings was the peak-RSS
    problem) and the return value is empty.
    """
    findings: list[Finding] = []
    if rule_errors is None:
        rule_errors = []
    rel_files = list(table.files)
    resolver = ImportResolver(rel_files)

    # Isolate one rule’s duration and exceptions so other diagnostics survive a failed rule.
    # Called by run_per_file_rules, run_cross_file_rules. Inputs: name, fn.
    def _timed(name, fn):
        if profiler is None:
            try:
                out = fn()
            except Exception as exc:
                rule_errors.append((name, exc))
                return []
        else:
            with profiler.stage(name) as st:
                try:
                    out = fn()
                except Exception as exc:
                    st.status = "error"
                    st.meta["error"] = f"{type(exc).__name__}: {exc}"
                    rule_errors.append((name, exc))
                    return []
                st.findings = len(out)
        if sink is not None:
            sink(out)
            return []
        return out

    findings.extend(_timed("rule_r1", lambda: rule_r1_undefined_function(table)))
    findings.extend(_timed(
        "rule_r2", lambda: rule_r2_wrong_arg_count(table, resolver=resolver)))
    findings.extend(_timed(
        "rule_r3",
        lambda: rule_r3_duplicate_definition(table, resolver=resolver)))
    findings.extend(_timed(
        "rule_r4", lambda: rule_r4_circular_import(table, resolver=resolver)))
    findings.extend(_timed("rule_r5", lambda: rule_r5_dead_function(table)))
    findings.extend(_timed("rule_r6", lambda: rule_r6_banned_function(table)))
    findings.extend(_timed("rule_r7", lambda: rule_r7_missing_config_key(table)))
    findings.extend(_timed("rule_r8", lambda: rule_r8_missing_db_table(table)))
    findings.extend(_timed("rule_r9", lambda: rule_r9_deprecated_package(table)))
    findings.extend(_timed("rule_r10", lambda: rule_r10_old_api_version(table)))
    findings.extend(_timed(
        "rule_b4", lambda: rule_b4_missing_import(table, resolver=resolver)))
    return findings


def run_all(root: str | Path, files, table: SymbolTable,
            profiler=None, context=None, rule_errors=None) -> list[Finding]:
    """Run every own rule (R1-R10, B1-B6, SYNTAX) and return the findings.

    *root* is the project root, *files* are paths relative to it (as
    returned by :func:`codescope.input.discover_files`), and *table* is
    the finished whole-project symbol table from
    :func:`codescope.symbol_table.build`.

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records one timed stage per rule (``rule_syntax``, ``rule_r1`` …
    ``rule_r10``, ``rule_b1_b2_b3_b5_b6``, ``rule_b4``) plus a
    ``rules_dedup_sort`` stage, each with its finding count. Passing
    no profiler changes nothing about the findings.

    *context* (optional :class:`codescope.scan_context.ScanContext`,
    Phase 5) is the shared single-pass parse context: SYNTAX and
    the B-rules run on its stored trees instead of re-reading and
    re-parsing every file.

    Rule isolation (Phase 3, Hot Fix 2): every rule runs in its own
    guard. A rule that raises (the old R4 RecursionError used to
    discard EVERY own-rule finding) records its failure — in
    *rule_errors* (a list the caller passes, appended with
    ``(stage_name, exception)``) and, when a profiler is given, as
    an ``error`` status on that rule's stage — and the scan
    continues with the other rules' findings.

    Implemented as :func:`run_per_file_rules` (SYNTAX + B1–B6, the
    cacheable half) followed by :func:`run_cross_file_rules`
    (R1–R10 + B4, always re-run) — same rules, same order of
    findings after the final dedup + sort.
    """
    if rule_errors is None:
        rule_errors = []
    findings = run_per_file_rules(
        root, files, table, profiler=profiler, context=context,
        rule_errors=rule_errors)
    findings.extend(run_cross_file_rules(
        table, profiler=profiler, rule_errors=rule_errors))
    if profiler is None:
        findings = dedup_findings(findings)
        findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    else:
        with profiler.stage("rules_dedup_sort") as st:
            findings = dedup_findings(findings)
            findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
            st.findings = len(findings)
    return findings
