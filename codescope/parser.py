# Turns Python source into tokens or an AST and JS/TS source into native Tree-sitter trees. Scan
# context and the explorer consume trees and diagnostics.
"""CodeScope parsing stage — tokens and syntax trees (lexer + parser).

Python files are parsed with the stdlib :mod:`ast` and :mod:`tokenize`
modules. JavaScript / TypeScript files are parsed with Tree-sitter when
it is installed; if it is not installed, the parser records that fact
and returns ``(None, error)`` instead of crashing the scan. A file with
a syntax error never stops the scan — the caller turns the returned
error into a SYNTAX finding.

See DESIGN.md for the module contract.
"""
from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path

# --- Tree-sitter, imported guardedly (see module docstring) -------------
_TREE_SITTER_ERROR: str | None = None
try:
    from tree_sitter import Language, Parser  # type: ignore[import]
except ImportError as _exc:  # pragma: no cover - environment dependent
    Language = None  # type: ignore[assignment]
    Parser = None  # type: ignore[assignment]
    _TREE_SITTER_ERROR = f"tree-sitter is not installed: {_exc}"

_JS_LANGUAGES: dict[str, object] = {}
_JS_LOAD_ERROR: str | None = None


def tree_sitter_available() -> bool:
    """True if the tree-sitter package could be imported."""
    return Language is not None


def tree_sitter_status() -> str:
    """Short human-readable status of the Tree-sitter setup."""
    if Language is None:
        return _TREE_SITTER_ERROR or "tree-sitter is not installed"
    return "tree-sitter available"


# Called by standalone lexer demo and parser tests. Inputs: text. Returns list[str].
def tokenize_python(text: str) -> list[str]:
    """Return the token strings of Python *text* (lexer stage).

    Comments, newlines, indentation markers and the end marker are left
    out; what remains is the meaningful token stream. On a tokenize
    error the tokens collected so far are returned.
    """
    # The tokenizer owns lexical state. Filtering trivia here keeps punctuation and operators
    # visible to the standalone demo.
    tokens: list[str] = []
    skip = {
        tokenize.ENDMARKER,
        tokenize.ENCODING,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.COMMENT,
        tokenize.INDENT,
        tokenize.DEDENT,
    }
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type not in skip:
                tokens.append(tok.string)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return tokens


# Called by scan_context.build_scan_context and parse_file. Inputs: path, text. Returns
# tuple[ast.Module | None, str | None].
def parse_python(path: str | Path, text: str) -> tuple[ast.Module | None, str | None]:
    """Parse Python *text* into an AST.

    Returns ``(tree, None)`` on success and ``(None, error)`` on a
    syntax error, where *error* names the line, e.g.
    ``"SyntaxError at line 3: expected ':'"``. Never raises for bad code.
    """
    try:
        # CPython resolves grammar and operator precedence. AST construction does not import or
        # execute the submitted module.
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        line = exc.lineno or 0
        return None, f"SyntaxError at line {line}: {exc.msg}"
    except ValueError as exc:  # e.g. null bytes in the source
        return None, f"SyntaxError at line 0: {exc}"
    return tree, None


# Called by parse_js. Inputs: kind.
def _load_js_language(kind: str):
    """Load a Tree-sitter Language object for *kind* ('js', 'ts', 'tsx').

    Tries the modern ``tree_sitter_javascript`` / ``tree_sitter_typescript``
    capsule API first, then the older shared-library API. Returns None
    (and records the reason) when the language package is missing.
    """
    global _JS_LOAD_ERROR
    # Keep the Python Language wrapper alive for reuse. The grammar wheel owns its static native
    # language descriptor.
    if kind in _JS_LANGUAGES:
        return _JS_LANGUAGES[kind]
    lang = None
    try:
        if kind == "js":
            import tree_sitter_javascript as ts_js  # type: ignore[import]

            # tree-sitter-javascript 0.25.0 exposes the capsule API as
            # language(); language_javascript() was the older name and no
            # longer exists (verified 2026-12-01: the old call raised
            # AttributeError, so every JS file silently fell back to the
            # regex scan and `console.log(...)` was misread as a bare
            # `log(...)` call, a false R1). Try the old name first, then
            # the current one.
            # The installed extension returns a PyCapsule. Language wraps the descriptor without a
            # manual free in CodeScope.
            lang = Language(_call_language_fn(ts_js, ("language_javascript", "language")))
        elif kind == "ts":
            import tree_sitter_typescript as ts_ts  # type: ignore[import]

            lang = Language(ts_ts.language_typescript())
        elif kind == "tsx":
            import tree_sitter_typescript as ts_ts  # type: ignore[import]

            lang = Language(ts_ts.language_tsx())
    except Exception as exc:  # missing package or old API shape
        _JS_LOAD_ERROR = f"tree-sitter language package missing for {kind}: {exc}"
        return None
    _JS_LANGUAGES[kind] = lang
    return lang


# Called by _load_js_language. Inputs: module, names. Returns fn result. Raises AttributeError.
def _call_language_fn(module, names: tuple[str, ...]):
    """Call the first available language factory on *module*.

    Language packages renamed their factory between versions
    (e.g. ``language_javascript`` -> ``language``); try each name in
    order and raise AttributeError if none exists.
    """
    for name in names:
        fn = getattr(module, name, None)
        if fn is not None:
            return fn()
    raise AttributeError(
        f"module {getattr(module, '__name__', module)!r} has none of {names}"
    )


# Called by parse_js. Inputs: node, depth.
def _first_error_line(node, depth: int = 0):
    """Line number (1-based) of the first ERROR node under *node*."""
    if node.type == "ERROR":
        return node.start_point[0] + 1
    if depth > 200:
        return None
    for child in node.children:
        line = _first_error_line(child, depth + 1)
        if line is not None:
            return line
    return None


# ``export type * from '...'`` / ``export type * as ns from '...'``
# (TypeScript >= 5.0 type-only star re-exports) are valid TS, but the
# bundled tree-sitter-typescript grammar (0.23.x) rejects them, which
# produced a false Critical SYNTAX on real code (got's source/index.ts,
# round-3 audit). The sibling forms ``export type {X} from`` and
# ``export * as ns from`` already parse. For TS/TSX files the ``type``
# keyword of a star re-export is blanked to spaces before parsing —
# same length, so every byte offset and line number in the tree still
# points at the original text, and the statement parses as the plain
# star re-export it is. Only the star form is rewritten (a string or
# comment containing the same words is blanked too, which changes
# nothing the later stages read: lengths and line breaks are kept).
_TS_TYPE_STAR_EXPORT_RE = re.compile(r"\b(export\s+)type(\s+\*)")


# Blank the type marker in a star re-export so the installed grammar can preserve source positions.
# Called by parse_js. Inputs: text. Returns str.
def _blank_ts_type_star_exports(text: str) -> str:
    return _TS_TYPE_STAR_EXPORT_RE.sub(
        lambda m: m.group(1) + " " * 4 + m.group(2), text)


# ``importOriginal<typeof import("./client")>()`` — a generic call
# whose first type argument is a ``typeof import(...)`` type query
# (the standard Vitest mock pattern) — is valid TypeScript, but
# the bundled tree-sitter-typescript grammar rejects an import
# type as the FIRST generic argument (``f<string, typeof
# import("./x")>()`` and ``type T = typeof import("./x")`` parse;
# ``f<typeof import("./x")>()`` and ``f<import("./x")>()`` do
# not), which produced false SYNTAX findings on real test files
# (round-4 audit). The ``import("...")`` part is replaced by a
# same-length identifier, so ``typeof import("./x")`` reads as
# the ``typeof SomeName`` type query it is, offsets and line
# numbers are unchanged, and a trailing member access
# (``typeof import("./x").Foo``) still parses. Only the type-
# query / first-generic-argument shapes are rewritten: a dynamic
# ``import("./x")`` expression is untouched, so import
# extraction still sees it. A string or comment containing the
# same words is rewritten too, which changes nothing the later
# stages read (lengths and line breaks are kept).
_TS_IMPORT_TYPE_RE = re.compile(
    r"(?P<prefix>\btypeof\s+|<\s*)"
    r"(?P<call>import\s*\(\s*(?P<quote>['\"])[^'\"]*(?P=quote)\s*\))")


# Mask unsupported import type queries before TS parsing while retaining ordinary dynamic imports.
# Called by parse_js. Inputs: text. Returns str.
def _blank_ts_import_types(text: str) -> str:
    # Inputs: match. Returns str.
    def replace(match: re.Match) -> str:
        call = match.group("call")
        # Same-length identifier: ``import("./x")`` -> ``Ixxxxxxx``.
        return match.group("prefix") + "I" + "x" * (len(call) - 1)

    return _TS_IMPORT_TYPE_RE.sub(replace, text)


# Called by scan_context.build_scan_context and parse_file. Inputs: path, text. Returns tuple.
def parse_js(path: str | Path, text: str):
    """Parse JavaScript / TypeScript *text* with Tree-sitter.

    Returns ``(tree, None)`` on success, ``(tree, error)`` when the tree
    was built but contains a syntax error (the tree is still returned so
    later stages can extract what they can), and ``(None, error)`` when
    Tree-sitter is unavailable or parsing failed outright. Never raises.
    """
    if Language is None or Parser is None:
        return None, _TREE_SITTER_ERROR or "tree-sitter is not installed"
    suffix = Path(path).suffix.lower()
    kind = "js"
    if suffix == ".ts":
        kind = "ts"
    elif suffix == ".tsx":
        kind = "tsx"
    lang = _load_js_language(kind)
    if lang is None:
        return None, _JS_LOAD_ERROR or f"no tree-sitter grammar for {suffix}"
    if kind in ("ts", "tsx"):
        # Valid TS the bundled grammar cannot read yet (see
        # _TS_TYPE_STAR_EXPORT_RE / _TS_IMPORT_TYPE_RE);
        # blanked length-preservingly.
        text = _blank_ts_import_types(_blank_ts_type_star_exports(text))
    try:
        # The binding borrows the encoded bytes during parsing. The returned Tree wrapper manages
        # the native tree and node lifetime.
        parser = Parser(lang)
        tree = parser.parse(text.encode("utf-8", errors="replace"))
    except Exception as exc:
        return None, f"Tree-sitter parse failed for {path}: {exc}"
    # Keep recoverable trees inspectable. Tree-sitter rows start at zero while user diagnostics
    # start at one.
    root = tree.root_node
    if root.has_error:
        line = _first_error_line(root) or 0
        return tree, f"SyntaxError at line {line}: invalid JavaScript/TypeScript syntax"
    return tree, None


# Called by server.get_file_ast and standalone parser callers. Inputs: path, text.
def parse_file(path: str | Path, text: str):
    """Dispatch to the right parser by file extension.

    Returns ``(tree, error)`` like :func:`parse_python` /
    :func:`parse_js`. Extensions with no parser return ``(None, None)`` —
    the file is simply not parsed in depth.
    """
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        return parse_python(path, text)
    if suffix in {".js", ".jsx", ".ts", ".tsx"}:
        return parse_js(path, text)
    return None, None


__all__ = [
    "tokenize_python",
    "parse_python",
    "parse_js",
    "parse_file",
    "tree_sitter_available",
    "tree_sitter_status",
]
