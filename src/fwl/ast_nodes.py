"""Nodos del AST de FWL y del AST validado que consume el lowering."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TypeAlias

from fwl.diagnostics import Span
from fwl.intervals import IntervalSet
from fwl.ir import Extras, Field, Verdict


@dataclass(frozen=True)
class IpLiteral:
    octets: tuple[int, int, int, int]
    span: Span


@dataclass(frozen=True)
class CidrLiteral:
    octets: tuple[int, int, int, int]
    prefix: int
    span: Span


@dataclass(frozen=True)
class IpRangeLiteral:
    start: tuple[int, int, int, int]
    end: tuple[int, int, int, int]
    span: Span


@dataclass(frozen=True)
class NumberLiteral:
    value: int
    span: Span


@dataclass(frozen=True)
class NumberRangeLiteral:
    start: int
    end: int
    span: Span


@dataclass(frozen=True)
class ReferenceLiteral:
    name: str
    span: Span


SetElement: TypeAlias = (
    IpLiteral
    | CidrLiteral
    | IpRangeLiteral
    | NumberLiteral
    | NumberRangeLiteral
    | ReferenceLiteral
)


@dataclass(frozen=True)
class SetLiteral:
    elements: tuple[SetElement, ...]
    span: Span


@dataclass(frozen=True)
class ProtocolAtom:
    protocol: int
    span: Span


@dataclass(frozen=True)
class MatchAtom:
    field: Field
    values: SetLiteral
    span: Span


@dataclass(frozen=True)
class AndAtom:
    operands: tuple[Condition, ...]
    span: Span


@dataclass(frozen=True)
class OrAtom:
    operands: tuple[Condition, ...]
    span: Span


@dataclass(frozen=True)
class NotAtom:
    operand: Condition
    span: Span


Condition: TypeAlias = ProtocolAtom | MatchAtom | AndAtom | OrAtom | NotAtom


@dataclass(frozen=True)
class StateModifier:
    states: tuple[str, ...]
    span: Span


@dataclass(frozen=True)
class RateModifier:
    amount: int
    unit: str
    span: Span


@dataclass(frozen=True)
class LogModifier:
    prefix: str | None
    span: Span


@dataclass(frozen=True)
class CountModifier:
    span: Span


Modifier: TypeAlias = StateModifier | RateModifier | LogModifier | CountModifier


@dataclass(frozen=True)
class SourceRule:
    verdict: Verdict
    condition: Condition | None
    modifiers: tuple[Modifier, ...]
    span: Span


@dataclass(frozen=True)
class DefineDeclaration:
    name: str
    values: SetLiteral
    span: Span


@dataclass(frozen=True)
class ChainDeclaration:
    name: str
    policy: Verdict
    rules: tuple[SourceRule, ...]
    span: Span


@dataclass(frozen=True)
class Program:
    definitions: tuple[DefineDeclaration, ...]
    chains: tuple[ChainDeclaration, ...]


class SetKind(StrEnum):
    ADDRESS = "address"
    PORT = "port"


@dataclass(frozen=True)
class ResolvedSet:
    kind: SetKind
    values: IntervalSet
    span: Span


@dataclass(frozen=True)
class ProtocolCondition:
    protocol: int
    span: Span


@dataclass(frozen=True)
class MatchCondition:
    field: Field
    values: ResolvedSet
    span: Span


@dataclass(frozen=True)
class AndCondition:
    operands: tuple[ValidatedCondition, ...]
    span: Span


@dataclass(frozen=True)
class OrCondition:
    operands: tuple[ValidatedCondition, ...]
    span: Span


@dataclass(frozen=True)
class NotCondition:
    operand: ValidatedCondition
    span: Span


ValidatedCondition: TypeAlias = (
    ProtocolCondition | MatchCondition | AndCondition | OrCondition | NotCondition
)


@dataclass(frozen=True)
class ValidatedRule:
    verdict: Verdict
    condition: ValidatedCondition | None
    extras: Extras
    span: Span


@dataclass(frozen=True)
class ValidatedChain:
    name: str
    policy: Verdict
    rules: tuple[ValidatedRule, ...]
    span: Span


@dataclass(frozen=True)
class ValidatedProgram:
    chains: tuple[ValidatedChain, ...]
