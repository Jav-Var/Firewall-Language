"""Representación intermedia neutral del compilador FWL."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TypeAlias

from fwl.intervals import IntervalSet


class Field(StrEnum):
    PROTO = "proto"
    SRC = "src"
    DST = "dst"
    SPORT = "sport"
    DPORT = "dport"


FIELD_BITS: dict[Field, int] = {
    Field.PROTO: 8,
    Field.SRC: 32,
    Field.DST: 32,
    Field.SPORT: 16,
    Field.DPORT: 16,
}


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REJECT = "reject"


@dataclass(frozen=True)
class Match:
    field: Field
    values: IntervalSet


@dataclass(frozen=True)
class And:
    operands: tuple[Pred, ...]


@dataclass(frozen=True)
class Or:
    operands: tuple[Pred, ...]


@dataclass(frozen=True)
class Not:
    operand: Pred


@dataclass(frozen=True)
class TrueP:
    """Coincide con todos los paquetes."""


Pred: TypeAlias = Match | And | Or | Not | TrueP


@dataclass(frozen=True)
class Cube:
    proto: IntervalSet = field(default_factory=lambda: IntervalSet.full(8))
    src: IntervalSet = field(default_factory=lambda: IntervalSet.full(32))
    dst: IntervalSet = field(default_factory=lambda: IntervalSet.full(32))
    sport: IntervalSet = field(default_factory=lambda: IntervalSet.full(16))
    dport: IntervalSet = field(default_factory=lambda: IntervalSet.full(16))

    @classmethod
    def full(cls) -> Cube:
        """Devuelve el cubo que coincide con todos los paquetes."""
        return cls()

    def get(self, f: Field) -> IntervalSet:
        """Devuelve el conjunto asociado a un campo."""
        return {
            Field.PROTO: self.proto,
            Field.SRC: self.src,
            Field.DST: self.dst,
            Field.SPORT: self.sport,
            Field.DPORT: self.dport,
        }[f]

    def with_field(self, f: Field, values: IntervalSet) -> Cube:
        """Devuelve una copia con un campo sustituido."""
        if f is Field.PROTO:
            return replace(self, proto=values)
        if f is Field.SRC:
            return replace(self, src=values)
        if f is Field.DST:
            return replace(self, dst=values)
        if f is Field.SPORT:
            return replace(self, sport=values)
        return replace(self, dport=values)

    def intersect(self, other: Cube) -> Cube:
        """Devuelve la intersección campo a campo de dos cubos."""
        return Cube(
            proto=self.proto.intersect(other.proto),
            src=self.src.intersect(other.src),
            dst=self.dst.intersect(other.dst),
            sport=self.sport.intersect(other.sport),
            dport=self.dport.intersect(other.dport),
        )

    def is_empty(self) -> bool:
        """Indica si algún campo tiene el conjunto vacío."""
        return any(
            values.is_empty()
            for values in (self.proto, self.src, self.dst, self.sport, self.dport)
        )


@dataclass(frozen=True)
class Extras:
    states: frozenset[str] = frozenset()
    rate: tuple[int, str] | None = None
    log: bool = False
    log_prefix: str | None = None
    count: bool = False


@dataclass(frozen=True)
class Rule:
    pred: Pred
    verdict: Verdict
    extras: Extras
    line: int
    column: int = 1
    cubes: tuple[Cube, ...] = field(default=())


@dataclass(frozen=True)
class Chain:
    name: str
    policy: Verdict
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class Policy:
    chains: tuple[Chain, ...]
