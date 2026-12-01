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
    t0 = time.monotonic()
    collector = _PythonCollector(table, file)
    collector.visit(tree)
    collector.finish()
    if profiler is not None:
        profiler.add("ast_processing", (time.monotonic() - t0) * 1000.0,
                     files=1)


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
        table.exported_functions.add(match.group(1))
    for match in re.finditer(r"\bexport\s+(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)", text):
        table.exported_functions.add(match.group(1))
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
        table.name_uses.add(name)
    # Attribute calls obj.name( — record the attribute name.
    for match in re.finditer(r"\.\s*([A-Za-z_$][\w$]*)\s*\(", text):
        name = match.group(1)
        line = text.count("\n", 0, match.start()) + 1
        table.calls.setdefault(file, []).append(
            CallSite(name=name, file=file, line=line, col=0,
                     arg_count=None, is_attribute=True)
        )
        table.name_uses.add(name)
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
                            profiler=None):
    """JS/TS collection using the Tree-sitter tree."""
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
                table.name_uses.add(node_text(node))
        elif ntype == "shorthand_property_identifier":
            # `{detect}` in an object literal reads `detect`; in a
            # destructuring pattern (`const {detect} = x`) it binds
            # it instead, which is not a use.
            if parent_type == "object":
                table.name_uses.add(node_text(node))
        elif ntype == "property_identifier":
            # `obj.prop` reads `prop`; an object-literal key or a
            # method-definition name does not.
            if parent_type == "member_expression":
                table.name_uses.add(node_text(node))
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
                table.exported_functions.add(m.group(1))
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


def _collect_config_and_tables(table: SymbolTable, root: Path, files: list[str]):
    for rel in files:
        if Path(rel).name == "config.json":
            table.has_config = True
            try:
                data = json.loads((root / rel).read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if isinstance(data, dict):
                table.config_keys.update(str(k) for k in data.keys())
    for rel in files:
        if Path(rel).suffix.lower() == ".sql":
            table.has_schema = True
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for match in _CREATE_TABLE_RE.finditer(text):
                table.db_tables.add(match.group(2))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _read_text(root: Path, rel: str) -> str | None:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def build(root: str | Path, files, all_files=None, profiler=None) -> SymbolTable:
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
        _collect_config_and_tables(table, root, rel_files)
    else:
        t0 = time.monotonic()
        _collect_config_and_tables(table, root, rel_files)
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
    return table


__all__ = [
    "FunctionDef",
    "Import",
    "CallSite",
    "ConfigUse",
    "SqlUse",
    "ApiUse",
    "SymbolTable",
    "build",
]
