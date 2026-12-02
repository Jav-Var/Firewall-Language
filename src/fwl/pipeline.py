"""Orquestación de las fases del compilador y resultados de la CLI."""

from __future__ import annotations

import re
from dataclasses import dataclass

from fwl.analysis.checks import analyze_policy
from fwl.ast_nodes import ValidatedProgram
from fwl.backends.nft import emit, rate_warnings
from fwl.diagnostics import Diagnostic, Severity, Span, has_errors, sort_diagnostics
from fwl.ir import Policy
from fwl.lowering import lower_program
from fwl.normalize import normalize_policy
from fwl.parser import parse_source
from fwl.semantics import validate_program

TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FAMILIES = ("ip", "inet")


@dataclass(frozen=True)
class CompileOptions:
    table: str = "fwl"
    family: str = "ip"
    analyze: bool = True


@dataclass(frozen=True)
class CompileResult:
    output: str | None
    diagnostics: tuple[Diagnostic, ...]
    policy: Policy | None


def _option_diagnostics(options: CompileOptions) -> tuple[Diagnostic, ...]:
    """Valida la tabla y la familia solicitadas al backend."""
    diagnostics: list[Diagnostic] = []
    if not TABLE_NAME.fullmatch(options.table):
        diagnostics.append(
            Diagnostic(
                "E100",
                Severity.ERROR,
                f"invalid table name {options.table!r}",
                Span(1, 1),
                hint="use letters, digits and underscores, starting with a letter",
            )
        )
    if options.family not in FAMILIES:
        diagnostics.append(
            Diagnostic(
                "E100",
                Severity.ERROR,
                f"unsupported family {options.family!r}",
                Span(1, 1),
                hint="use ip or inet",
            )
        )
    return tuple(diagnostics)


def _front_end(text: str) -> tuple[ValidatedProgram | None, tuple[Diagnostic, ...]]:
    """Ejecuta análisis léxico, sintáctico y semántico."""
    program, parse_diagnostics = parse_source(text)
    if program is None:
        return None, parse_diagnostics
    validated, semantic_diagnostics = validate_program(program)
    return validated, parse_diagnostics + semantic_diagnostics


def check_source(text: str) -> tuple[Diagnostic, ...]:
    """Parsea, valida y normaliza sin generar código."""
    validated, diagnostics = _front_end(text)
    if validated is None or has_errors(diagnostics):
        return sort_diagnostics(diagnostics)
    _, normalization_diagnostics = normalize_policy(lower_program(validated))
    return sort_diagnostics(diagnostics + normalization_diagnostics)


def analyze_source(text: str) -> tuple[Diagnostic, ...]:
    """Ejecuta el front-end y el análisis estático sin generar código."""
    validated, diagnostics = _front_end(text)
    if validated is None or has_errors(diagnostics):
        return sort_diagnostics(diagnostics)

    policy, normalization_diagnostics = normalize_policy(lower_program(validated))
    diagnostics += normalization_diagnostics
    if has_errors(diagnostics):
        return sort_diagnostics(diagnostics)
    diagnostics += analyze_policy(policy)
    return sort_diagnostics(diagnostics)


def compile_source(
    text: str, options: CompileOptions = CompileOptions()
) -> CompileResult:
    """Compila el código FWL hasta texto nftables."""
    diagnostics = _option_diagnostics(options)
    validated, front_end_diagnostics = _front_end(text)
    diagnostics += front_end_diagnostics
    if validated is None or has_errors(diagnostics):
        return CompileResult(None, sort_diagnostics(diagnostics), None)

    policy, normalization_diagnostics = normalize_policy(lower_program(validated))
    diagnostics += normalization_diagnostics
    if has_errors(diagnostics):
        return CompileResult(None, sort_diagnostics(diagnostics), policy)

    diagnostics += rate_warnings(policy)
    if options.analyze:
        diagnostics += analyze_policy(policy)
    if has_errors(diagnostics):
        return CompileResult(None, sort_diagnostics(diagnostics), policy)

    output = emit(policy, table=options.table, family=options.family)
    return CompileResult(output, sort_diagnostics(diagnostics), policy)
