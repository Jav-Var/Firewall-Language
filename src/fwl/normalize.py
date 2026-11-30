"""Normalización de predicados del IR: NNF, DNF y fusión de cubos."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TypeAlias

from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.intervals import IntervalSet
from fwl.ir import (
    FIELD_BITS,
    And,
    Chain,
    Cube,
    Field,
    Match,
    Or,
    Policy,
    Pred,
    Rule,
    TrueP,
)

MAX_CUBES = 256


@dataclass(frozen=True)
class _TrueNode:
    pass


@dataclass(frozen=True)
class _FalseNode:
    pass


@dataclass(frozen=True)
class _MatchNode:
    field: Field
    values: IntervalSet


@dataclass(frozen=True)
class _AndNode:
    operands: tuple[NNF, ...]


@dataclass(frozen=True)
class _OrNode:
    operands: tuple[NNF, ...]


NNF: TypeAlias = _TrueNode | _FalseNode | _MatchNode | _AndNode | _OrNode


def _negate(node: NNF) -> NNF:
    """Aplica De Morgan y complementa las hojas de un nodo NNF."""
    if isinstance(node, _TrueNode):
        return _FalseNode()
    if isinstance(node, _FalseNode):
        return _TrueNode()
    if isinstance(node, _MatchNode):
        return _MatchNode(node.field, node.values.complement(_bits(node.field)))
    if isinstance(node, _AndNode):
        return _OrNode(tuple(_negate(operand) for operand in node.operands))
    return _AndNode(tuple(_negate(operand) for operand in node.operands))


def _bits(field: Field) -> int:
    """Devuelve el ancho en bits de un campo del IR."""
    return FIELD_BITS[field]


def _to_nnf(predicate: Pred) -> NNF:
    """Transforma un predicado a forma normal negativa."""
    if isinstance(predicate, TrueP):
        return _TrueNode()
    if isinstance(predicate, Match):
        return _MatchNode(predicate.field, predicate.values)
    if isinstance(predicate, And):
        return _AndNode(tuple(_to_nnf(operand) for operand in predicate.operands))
    if isinstance(predicate, Or):
        return _OrNode(tuple(_to_nnf(operand) for operand in predicate.operands))
    return _negate(_to_nnf(predicate.operand))


def _to_dnf(node: NNF, limit: int) -> tuple[list[Cube], bool]:
    """Distribuye las conjunciones y devuelve cubos; el booleano indica desbordamiento."""
    if isinstance(node, _FalseNode):
        return [], False
    if isinstance(node, _TrueNode):
        return [Cube.full()], False
    if isinstance(node, _MatchNode):
        if node.values.is_empty():
            return [], False
        return [Cube.full().with_field(node.field, node.values)], False
    if isinstance(node, _OrNode):
        cubes: list[Cube] = []
        for operand in node.operands:
            operand_cubes, overflow = _to_dnf(operand, limit)
            cubes.extend(operand_cubes)
            if len(cubes) > limit:
                return cubes[:limit], True
            if overflow:
                return cubes, True
        return cubes, False
    cubes = [Cube.full()]
    for operand in node.operands:
        operand_cubes, overflow = _to_dnf(operand, limit)
        if overflow:
            return cubes, True
        combined: list[Cube] = []
        for cube in cubes:
            for other in operand_cubes:
                intersected = cube.intersect(other)
                if not intersected.is_empty():
                    combined.append(intersected)
                    if len(combined) > limit:
                        return combined[:limit], True
        cubes = combined
    return cubes, False


def _fuse_on_field(cubes: tuple[Cube, ...], field: Field) -> tuple[Cube, ...]:
    """Fusiona cubos que solo difieren en un campo."""
    groups: dict[tuple[IntervalSet, ...], list[int]] = {}
    other_fields = tuple(item for item in Field if item is not field)
    for index, cube in enumerate(cubes):
        key = tuple(cube.get(item) for item in other_fields)
        groups.setdefault(key, []).append(index)
    fused: list[Cube] = []
    used: set[int] = set()
    for index, cube in enumerate(cubes):
        if index in used:
            continue
        key = tuple(cube.get(item) for item in other_fields)
        members = [cubes[item] for item in groups[key]]
        values = members[0].get(field)
        for member in members[1:]:
            values = values.union(member.get(field))
        fused.append(members[0].with_field(field, values))
        used.update(groups[key])
    return tuple(fused)


def _fuse_cubes(cubes: tuple[Cube, ...]) -> tuple[Cube, ...]:
    """Aplica la fusión por campo hasta alcanzar un punto fijo."""
    current = cubes
    while True:
        previous = current
        for field in Field:
            current = _fuse_on_field(current, field)
        if current == previous:
            return current


def normalize_rule(rule: Rule, limit: int = MAX_CUBES) -> tuple[Rule, Diagnostic | None]:
    """Normaliza una regla y detecta el error E009 si la DNF es demasiado grande."""
    cubes, overflow = _to_dnf(_to_nnf(rule.pred), limit)
    if overflow:
        diagnostic = Diagnostic(
            code="E009",
            severity=Severity.ERROR,
            message=f"rule exceeds {limit} DNF cubes",
            span=Span(rule.line, rule.column),
            hint="simplify the boolean condition",
        )
        return replace(rule, cubes=()), diagnostic
    return replace(rule, cubes=_fuse_cubes(tuple(cubes))), None


def normalize_policy(
    policy: Policy, limit: int = MAX_CUBES
) -> tuple[Policy, tuple[Diagnostic, ...]]:
    """Normaliza todas las reglas de una política y acumula diagnósticos."""
    diagnostics: list[Diagnostic] = []
    chains: list[Chain] = []
    for chain in policy.chains:
        rules: list[Rule] = []
        for rule in chain.rules:
            normalized, diagnostic = normalize_rule(rule, limit)
            rules.append(normalized)
            if diagnostic is not None:
                diagnostics.append(diagnostic)
        chains.append(replace(chain, rules=tuple(rules)))
    return Policy(tuple(chains)), tuple(diagnostics)
