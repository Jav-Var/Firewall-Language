"""Bajada del AST validado a la representación intermedia."""

from __future__ import annotations

from fwl.ast_nodes import (
    AndCondition,
    MatchCondition,
    NotCondition,
    ProtocolCondition,
    ValidatedChain,
    ValidatedCondition,
    ValidatedProgram,
    ValidatedRule,
)
from fwl.intervals import IntervalSet
from fwl.ir import And, Chain, Field, Match, Not, Or, Policy, Pred, Rule, TrueP

TCP_OR_UDP = IntervalSet.from_ranges([(6, 6), (17, 17)])


def _protocol_values(protocol: int) -> IntervalSet:
    """Devuelve el conjunto de un único protocolo IP."""
    return IntervalSet.from_ranges([(protocol, protocol)])


def lower_condition(condition: ValidatedCondition) -> Pred:
    """Convierte una condición validada en un predicado del IR."""
    if isinstance(condition, ProtocolCondition):
        return Match(Field.PROTO, _protocol_values(condition.protocol))
    if isinstance(condition, MatchCondition):
        match = Match(condition.field, condition.values.values)
        if condition.field in (Field.SPORT, Field.DPORT):
            return And((Match(Field.PROTO, TCP_OR_UDP), match))
        return match
    if isinstance(condition, NotCondition):
        return Not(lower_condition(condition.operand))
    operands = tuple(lower_condition(child) for child in condition.operands)
    if isinstance(condition, AndCondition):
        return And(operands)
    return Or(operands)


def lower_rule(rule: ValidatedRule) -> Rule:
    """Convierte una regla validada en una regla del IR."""
    predicate = TrueP() if rule.condition is None else lower_condition(rule.condition)
    return Rule(
        pred=predicate,
        verdict=rule.verdict,
        extras=rule.extras,
        line=rule.span.line,
        column=rule.span.column,
    )


def lower_chain(chain: ValidatedChain) -> Chain:
    """Convierte una cadena validada en una cadena del IR."""
    return Chain(
        name=chain.name,
        policy=chain.policy,
        rules=tuple(lower_rule(rule) for rule in chain.rules),
    )


def lower_program(program: ValidatedProgram) -> Policy:
    """Convierte un programa validado en una política del IR."""
    return Policy(tuple(lower_chain(chain) for chain in program.chains))
