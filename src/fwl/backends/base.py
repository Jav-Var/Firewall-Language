"""Contrato de capacidades compartido por los backends."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.ir import Policy, Verdict


@dataclass(frozen=True)
class Capabilities:
    states: bool
    rate: bool
    log: bool
    count: bool
    reject: bool
    chain_policies: bool


class Backend(Protocol):
    name: str
    capabilities: Capabilities

    def emit(self, policy: Policy) -> str: ...


def _unsupported(message: str, line: int, column: int, hint: str) -> Diagnostic:
    """Construye el diagnóstico E100 de característica no soportada."""
    return Diagnostic("E100", Severity.ERROR, message, Span(line, column), hint)


def check_capabilities(policy: Policy, caps: Capabilities) -> tuple[Diagnostic, ...]:
    """Devuelve un E100 por cada característica que el backend no soporta."""
    diagnostics: list[Diagnostic] = []
    for chain in policy.chains:
        first_rule = chain.rules[0] if chain.rules else None
        line = first_rule.line if first_rule is not None else 1
        column = first_rule.column if first_rule is not None else 1
        if not caps.chain_policies and chain.policy is not Verdict.ALLOW:
            diagnostics.append(
                _unsupported(
                    f"chain '{chain.name}' policy is not supported by this backend",
                    line,
                    column,
                    "remove the explicit policy",
                )
            )
        for rule in chain.rules:
            if not caps.states and rule.extras.states:
                diagnostics.append(
                    _unsupported(
                        "state modifier is not supported by this backend",
                        rule.line,
                        rule.column,
                        "remove the state modifier",
                    )
                )
            if not caps.rate and rule.extras.rate is not None:
                diagnostics.append(
                    _unsupported(
                        "rate modifier is not supported by this backend",
                        rule.line,
                        rule.column,
                        "remove the rate modifier",
                    )
                )
            if not caps.log and rule.extras.log:
                diagnostics.append(
                    _unsupported(
                        "log modifier is not supported by this backend",
                        rule.line,
                        rule.column,
                        "remove the log modifier",
                    )
                )
            if not caps.count and rule.extras.count:
                diagnostics.append(
                    _unsupported(
                        "count modifier is not supported by this backend",
                        rule.line,
                        rule.column,
                        "remove the count modifier",
                    )
                )
            if not caps.reject and rule.verdict is Verdict.REJECT:
                diagnostics.append(
                    _unsupported(
                        "reject verdict is not supported by this backend",
                        rule.line,
                        rule.column,
                        "use deny instead",
                    )
                )
    return tuple(diagnostics)
