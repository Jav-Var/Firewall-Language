"""Diagnósticos del compilador con renderizado compatible con `rich`."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from io import StringIO

from rich.console import Console
from rich.text import Text


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True, order=True)
class Span:
    line: int
    column: int


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: Severity
    message: str
    span: Span
    hint: str | None = None

    def promoted(self) -> Diagnostic:
        """Devuelve el mismo diagnóstico convertido en error."""
        return replace(self, severity=Severity.ERROR)


def has_errors(diagnostics: tuple[Diagnostic, ...] | list[Diagnostic]) -> bool:
    """Indica si la lista contiene algún error."""
    return any(item.severity is Severity.ERROR for item in diagnostics)


def promote_warnings(diagnostics: tuple[Diagnostic, ...]) -> tuple[Diagnostic, ...]:
    """Convierte todas las advertencias en errores para el modo estricto."""
    return tuple(
        item.promoted() if item.severity is Severity.WARNING else item
        for item in diagnostics
    )


def sort_diagnostics(diagnostics: tuple[Diagnostic, ...]) -> tuple[Diagnostic, ...]:
    """Ordena los diagnósticos por posición y código."""
    return tuple(
        sorted(diagnostics, key=lambda item: (item.span.line, item.span.column, item.code))
    )


def render_diagnostics(
    diagnostics: tuple[Diagnostic, ...],
    source: str,
    path: str,
    *,
    color: bool = False,
) -> str:
    """Renderiza los diagnósticos con el estilo `archivo:línea:columna: ...`."""
    buffer = StringIO()
    console = Console(
        file=buffer,
        force_terminal=color,
        color_system="auto" if color else None,
        width=200,
        highlight=False,
    )
    lines = source.splitlines()
    for item in diagnostics:
        style = "bold red" if item.severity is Severity.ERROR else "bold yellow"
        header = (
            f"{path}:{item.span.line}:{item.span.column}: "
            f"{item.severity.value} {item.code}: {item.message}"
        )
        console.print(Text(header, style=style))
        if 1 <= item.span.line <= len(lines):
            source_line = lines[item.span.line - 1]
            prefix = Text("  | ", style="dim")
            console.print(prefix + Text(source_line))
            pointer = " " * max(0, item.span.column - 1) + "^"
            console.print(prefix + Text(pointer, style=style))
        if item.hint is not None:
            console.print(Text(f"  = hint: {item.hint}", style="dim"))
    return buffer.getvalue().rstrip("\n")
