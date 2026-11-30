"""Semántica de referencia paquete a paquete del IR de FWL."""

from __future__ import annotations

from dataclasses import dataclass

from fwl.ir import And, Chain, Cube, Field, Match, Or, Pred, Rule, TrueP, Verdict


@dataclass(frozen=True)
class Packet:
    proto: int
    src: int
    dst: int
    sport: int
    dport: int


def packet_value(packet: Packet, field: Field) -> int:
    """Devuelve el valor de un campo de un paquete."""
    return {
        Field.PROTO: packet.proto,
        Field.SRC: packet.src,
        Field.DST: packet.dst,
        Field.SPORT: packet.sport,
        Field.DPORT: packet.dport,
    }[field]


def eval_pred(predicate: Pred, packet: Packet) -> bool:
    """Evalúa un predicado del IR sobre un paquete."""
    if isinstance(predicate, TrueP):
        return True
    if isinstance(predicate, Match):
        return predicate.values.contains(packet_value(packet, predicate.field))
    if isinstance(predicate, And):
        return all(eval_pred(operand, packet) for operand in predicate.operands)
    if isinstance(predicate, Or):
        return any(eval_pred(operand, packet) for operand in predicate.operands)
    return not eval_pred(predicate.operand, packet)


def cube_matches(cube: Cube, packet: Packet) -> bool:
    """Indica si un paquete pertenece a un cubo."""
    return all(
        cube.get(field).contains(packet_value(packet, field))
        for field in Field
    )


def rule_matches(rule: Rule, packet: Packet) -> bool:
    """Evalúa los cubos normalizados de una regla."""
    return any(cube_matches(cube, packet) for cube in rule.cubes)


def eval_chain(chain: Chain, packet: Packet) -> Verdict:
    """Aplica la primera regla que coincide o la política por defecto."""
    for rule in chain.rules:
        if rule.extras.states or rule.extras.rate is not None:
            raise ValueError("state and rate modifiers are not supported by the evaluator")
        if eval_pred(rule.pred, packet):
            return rule.verdict
    return chain.policy
