"""Comprobaciones estáticas W001, W002 y W003 sobre el IR normalizado."""

from __future__ import annotations

import ipaddress

from z3 import And as ZAnd
from z3 import BoolVal
from z3 import Not as ZNot
from z3 import Or as ZOr

from fwl.analysis.z3_encoding import Formula, is_unsat, new_encoding
from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.evaluator import Packet
from fwl.ir import Chain, Policy, Rule, Verdict


def _is_static(rule: Rule) -> bool:
    """Indica si la regla no depende de `state` ni `rate`."""
    return not rule.extras.states and rule.extras.rate is None


def _example_packet(prior: Rule, current: Rule) -> Packet | None:
    """Construye un paquete de ejemplo determinista en la intersección."""
    for prior_cube in prior.cubes:
        for current_cube in current.cubes:
            overlap = prior_cube.intersect(current_cube)
            if overlap.is_empty():
                continue
            return Packet(
                proto=overlap.proto.ranges[0][0],
                src=overlap.src.ranges[0][0],
                dst=overlap.dst.ranges[0][0],
                sport=overlap.sport.ranges[0][0],
                dport=overlap.dport.ranges[0][0],
            )
    return None


def _conflicting(left: Verdict, right: Verdict) -> bool:
    """Indica si dos veredictos tienen un conflicto de política."""
    return (left is Verdict.ALLOW and right is not Verdict.ALLOW) or (
        right is Verdict.ALLOW and left is not Verdict.ALLOW
    )


def _format_packet(packet: Packet) -> str:
    """Describe un paquete de ejemplo con direcciones legibles."""
    source = str(ipaddress.IPv4Address(packet.src))
    destination = str(ipaddress.IPv4Address(packet.dst))
    return (
        f"proto={packet.proto} src={source} dst={destination} "
        f"sport={packet.sport} dport={packet.dport}"
    )


def analyze_chain(chain: Chain) -> tuple[Diagnostic, ...]:
    """Analiza una cadena y devuelve las advertencias de solapamiento."""
    encoding = new_encoding()
    diagnostics: list[Diagnostic] = []
    coverage: list[tuple[int, Rule, Formula]] = []
    for index, rule in enumerate(chain.rules, start=1):
        formula = encoding.encode_rule(rule)
        span = Span(rule.line, rule.column)
        if is_unsat(formula):
            diagnostics.append(
                Diagnostic(
                    "W003",
                    Severity.WARNING,
                    "rule is unsatisfiable; no packet can match it",
                    span,
                    hint="remove the impossible condition",
                )
            )
            continue

        earlier = ZOr([item[2] for item in coverage]) if coverage else BoolVal(False)
        if is_unsat(ZAnd(formula, ZNot(earlier))):
            diagnostics.append(
                Diagnostic(
                    "W001",
                    Severity.WARNING,
                    "rule is shadowed by earlier rules",
                    span,
                    hint="remove it or move it before the rules that cover it",
                )
            )
            continue

        for prior_index, prior_rule, prior_formula in coverage:
            if not _conflicting(prior_rule.verdict, rule.verdict):
                continue
            if is_unsat(ZAnd(prior_formula, formula)):
                continue
            packet = _example_packet(prior_rule, rule)
            if packet is None:
                continue
            diagnostics.append(
                Diagnostic(
                    "W002",
                    Severity.WARNING,
                    f"conflicting overlap with rule {prior_index} "
                    f"({prior_rule.verdict.value} vs {rule.verdict.value}); "
                    f"example packet {_format_packet(packet)}",
                    span,
                    hint="the earlier rule wins; reorder or narrow one of the rules",
                )
            )
            break

        if _is_static(rule):
            coverage.append((index, rule, formula))
    return tuple(diagnostics)


def analyze_policy(policy: Policy) -> tuple[Diagnostic, ...]:
    """Analiza todas las cadenas de una política."""
    diagnostics: list[Diagnostic] = []
    for chain in policy.chains:
        diagnostics.extend(analyze_chain(chain))
    return tuple(diagnostics)
