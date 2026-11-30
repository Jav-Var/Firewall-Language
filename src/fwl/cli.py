"""Interfaz de línea de órdenes de FWL."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Annotated, Literal

import typer
from rich.console import Console

from fwl.diagnostics import (
    Diagnostic,
    Severity,
    Span,
    has_errors,
    promote_warnings,
    render_diagnostics,
)
from fwl.pipeline import CompileOptions, check_source, compile_source

app = typer.Typer(add_completion=False, help="Compilador de reglas de firewall FWL")


def _console() -> Console:
    """Crea una consola de errores con color solo cuando es un terminal."""
    return Console(stderr=True, force_terminal=sys.stderr.isatty(), width=200)


def _report(
    path: Path,
    source: str,
    diagnostics: tuple[Diagnostic, ...],
    strict: bool,
    console: Console,
) -> None:
    """Muestra los diagnósticos y termina con el código de salida adecuado."""
    promoted = promote_warnings(diagnostics) if strict else diagnostics
    if promoted:
        rendered = render_diagnostics(promoted, source, str(path), color=sys.stderr.isatty())
        console.print(rendered, markup=False, highlight=False)
    if has_errors(diagnostics):
        raise typer.Exit(code=1)
    if strict and any(item.severity is Severity.WARNING for item in diagnostics):
        raise typer.Exit(code=2)


def _verify(path: Path) -> Diagnostic | None:
    """Comprueba la sintaxis nftables dentro de un namespace sin aplicar reglas."""
    if shutil.which("nft") is None or shutil.which("unshare") is None:
        return Diagnostic(
            "E100",
            Severity.ERROR,
            "verification tools are unavailable",
            Span(1, 1),
            hint="install nft and unshare or compile without --verify",
        )
    completed = subprocess.run(
        ["unshare", "-rn", "nft", "-c", "-f", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        return None
    detail = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
    return Diagnostic(
        "E100",
        Severity.ERROR,
        f"nft verification failed: {detail}",
        Span(1, 1),
        hint="review the generated rules",
    )


@app.command()
def check(
    file: Annotated[Path, typer.Argument(..., exists=True, readable=True, dir_okay=False)],
    strict: Annotated[bool, typer.Option("--strict")] = False,
) -> None:
    """Parsea y valida un archivo FWL sin generar reglas."""
    source = file.read_text(encoding="utf-8")
    _report(file, source, check_source(source), strict, _console())


@app.command()
def analyze(
    file: Annotated[Path, typer.Argument(..., exists=True, readable=True, dir_okay=False)],
    strict: Annotated[bool, typer.Option("--strict")] = False,
) -> None:
    """Ejecuta el análisis estático con Z3 sin generar reglas."""
    source = file.read_text(encoding="utf-8")
    result = compile_source(source)
    _report(file, source, result.diagnostics, strict, _console())


@app.command()
def compile(
    file: Annotated[Path, typer.Argument(..., exists=True, readable=True, dir_okay=False)],
    target: Annotated[str, typer.Option("--target")] = "nft",
    output: Annotated[Path | None, typer.Option("-o", "--output")] = None,
    table: Annotated[str, typer.Option("--table")] = "fwl",
    family: Annotated[Literal["ip", "inet"], typer.Option("--family")] = "ip",
    strict: Annotated[bool, typer.Option("--strict")] = False,
    verify: Annotated[bool, typer.Option("--verify")] = False,
) -> None:
    """Compila un archivo FWL a reglas nftables."""
    source = file.read_text(encoding="utf-8")
    console = _console()
    if target != "nft":
        unsupported = Diagnostic(
            "E100",
            Severity.ERROR,
            f"unsupported target {target!r}",
            Span(1, 1),
            hint="use nft",
        )
        _report(file, source, (unsupported,), strict, console)
        return

    result = compile_source(source, CompileOptions(table=table, family=family))
    if strict and any(item.severity is Severity.WARNING for item in result.diagnostics):
        _report(file, source, result.diagnostics, strict, console)
        return
    if result.output is None:
        _report(file, source, result.diagnostics, strict, console)
        return

    verification_diagnostic: Diagnostic | None = None
    temporary_path: Path | None = None
    if verify:
        if output is None:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".nft", encoding="utf-8", delete=False
            ) as handle:
                handle.write(result.output)
                temporary_path = Path(handle.name)
            verification_path = temporary_path
        else:
            verification_path = output
            verification_path.write_text(result.output, encoding="utf-8")
        verification_diagnostic = _verify(verification_path)
    elif output is not None:
        output.write_text(result.output, encoding="utf-8")
    else:
        typer.echo(result.output, nl=False)

    diagnostics = result.diagnostics
    if verification_diagnostic is not None:
        diagnostics += (verification_diagnostic,)
    if temporary_path is not None:
        temporary_path.unlink(missing_ok=True)
    _report(file, source, diagnostics, strict, console)
