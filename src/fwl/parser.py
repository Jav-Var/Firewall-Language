"""Parser FWL basado en Lark y conversión de errores sintácticos a E000."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from lark import Lark
from lark.exceptions import UnexpectedCharacters, UnexpectedToken, VisitError

from fwl.ast_nodes import Program
from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.transformer import FwlTransformer


@lru_cache(maxsize=1)
def _lark_parser() -> Lark:
    """Construye una única instancia LALR de la gramática."""
    grammar_path = Path(__file__).with_name("grammar.lark")
    return Lark(
        grammar_path.read_text(encoding="utf-8"),
        parser="lalr",
        lexer="contextual",
        propagate_positions=True,
        maybe_placeholders=True,
    )


def _expected_message(expected: object) -> str:
    """Convierte los tokens esperados de Lark en texto determinista."""
    if not isinstance(expected, (set, frozenset)):
        return ""
    names = sorted(str(item) for item in expected)
    return "; expected one of " + ", ".join(names) if names else ""


def parse_source(text: str) -> tuple[Program | None, tuple[Diagnostic, ...]]:
    """Parsea el código y devuelve el AST o diagnósticos E000."""
    try:
        tree = _lark_parser().parse(text)
    except UnexpectedToken as error:
        line = error.line or 1
        column = error.column or 1
        detail = _expected_message(error.expected)
        message = f"unexpected token {str(error.token)!r}{detail}"
        diagnostic = Diagnostic("E000", Severity.ERROR, message, Span(line, column))
        return None, (diagnostic,)
    except UnexpectedCharacters as error:
        line = error.line or 1
        column = error.column or 1
        detail = _expected_message(error.allowed)
        message = f"unexpected character {error.char!r}{detail}"
        diagnostic = Diagnostic("E000", Severity.ERROR, message, Span(line, column))
        return None, (diagnostic,)
    try:
        program = FwlTransformer().transform(tree)
    except VisitError as error:
        raise RuntimeError("internal error while transforming the parse tree") from error
    if not isinstance(program, Program):
        raise RuntimeError("internal error: the parse tree did not produce a Program")
    return program, ()
