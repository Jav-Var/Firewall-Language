"""Conversión del árbol de Lark al AST tipado de FWL."""

from __future__ import annotations

from typing import Any, cast

from lark import Token, Transformer, v_args
from lark.tree import Meta

from fwl.ast_nodes import (
    AndAtom,
    ChainDeclaration,
    CidrLiteral,
    Condition,
    CountModifier,
    DefineDeclaration,
    IpLiteral,
    IpRangeLiteral,
    LogModifier,
    MatchAtom,
    Modifier,
    NotAtom,
    NumberLiteral,
    NumberRangeLiteral,
    OrAtom,
    Program,
    ProtocolAtom,
    RateModifier,
    ReferenceLiteral,
    SetLiteral,
    SourceRule,
    StateModifier,
)
from fwl.diagnostics import Span
from fwl.ir import Field, Verdict


def _span(meta: Meta) -> Span:
    """Convierte la posición de Lark a un `Span` propio."""
    return Span(meta.line, meta.column)


def _octets(token: Token) -> tuple[int, int, int, int]:
    """Convierte un token IPv4 en sus cuatro octetos."""
    parts = [int(part) for part in str(token).split(".")]
    return parts[0], parts[1], parts[2], parts[3]


@v_args(meta=True)
class FwlTransformer(Transformer[Token, Any]):
    """Transforma cada regla de la gramática en un nodo del AST."""

    def start(self, meta: Meta, items: list[Any]) -> Program:
        definitions = tuple(item for item in items if isinstance(item, DefineDeclaration))
        chains = tuple(item for item in items if isinstance(item, ChainDeclaration))
        return Program(definitions, chains)

    def define(self, meta: Meta, items: list[Any]) -> DefineDeclaration:
        return DefineDeclaration(str(items[0]), items[1], _span(meta))

    def chain(self, meta: Meta, items: list[Any]) -> ChainDeclaration:
        return ChainDeclaration(str(items[0]), items[1], tuple(items[2:]), _span(meta))

    def chain_policy(self, meta: Meta, items: list[Any]) -> Verdict:
        return cast(Verdict, items[0])

    def chain_allow(self, meta: Meta, items: list[Any]) -> Verdict:
        return Verdict.ALLOW

    def chain_deny(self, meta: Meta, items: list[Any]) -> Verdict:
        return Verdict.DENY

    def verdict(self, meta: Meta, items: list[Any]) -> Verdict:
        return cast(Verdict, items[0])

    def verdict_allow(self, meta: Meta, items: list[Any]) -> Verdict:
        return Verdict.ALLOW

    def verdict_deny(self, meta: Meta, items: list[Any]) -> Verdict:
        return Verdict.DENY

    def verdict_reject(self, meta: Meta, items: list[Any]) -> Verdict:
        return Verdict.REJECT

    def rule(self, meta: Meta, items: list[Any]) -> SourceRule:
        condition: Condition | None = None
        modifiers: list[Modifier] = []
        for item in items[1:]:
            if isinstance(item, (StateModifier, RateModifier, LogModifier, CountModifier)):
                modifiers.append(item)
            else:
                condition = item
        return SourceRule(items[0], condition, tuple(modifiers), _span(meta))

    def or_expr_node(self, meta: Meta, items: list[Any]) -> OrAtom:
        return OrAtom(tuple(items), _span(meta))

    def and_expr_node(self, meta: Meta, items: list[Any]) -> AndAtom:
        return AndAtom(tuple(items), _span(meta))

    def not_expr_node(self, meta: Meta, items: list[Any]) -> NotAtom:
        return NotAtom(items[0], _span(meta))

    def tcp_atom(self, meta: Meta, items: list[Any]) -> ProtocolAtom:
        return ProtocolAtom(6, _span(meta))

    def udp_atom(self, meta: Meta, items: list[Any]) -> ProtocolAtom:
        return ProtocolAtom(17, _span(meta))

    def icmp_atom(self, meta: Meta, items: list[Any]) -> ProtocolAtom:
        return ProtocolAtom(1, _span(meta))

    def src_atom(self, meta: Meta, items: list[Any]) -> MatchAtom:
        return MatchAtom(Field.SRC, items[0], _span(meta))

    def dst_atom(self, meta: Meta, items: list[Any]) -> MatchAtom:
        return MatchAtom(Field.DST, items[0], _span(meta))

    def sport_atom(self, meta: Meta, items: list[Any]) -> MatchAtom:
        return MatchAtom(Field.SPORT, items[0], _span(meta))

    def dport_atom(self, meta: Meta, items: list[Any]) -> MatchAtom:
        return MatchAtom(Field.DPORT, items[0], _span(meta))

    def state_mod(self, meta: Meta, items: list[Any]) -> StateModifier:
        return StateModifier(tuple(str(item) for item in items), _span(meta))

    def rate_mod(self, meta: Meta, items: list[Any]) -> RateModifier:
        return RateModifier(int(items[0]), str(items[1]), _span(meta))

    def log_mod(self, meta: Meta, items: list[Any]) -> LogModifier:
        prefix = None if items[0] is None else str(items[0])[1:-1]
        return LogModifier(prefix, _span(meta))

    def count_mod(self, meta: Meta, items: list[Any]) -> CountModifier:
        return CountModifier(_span(meta))

    def set(self, meta: Meta, items: list[Any]) -> SetLiteral:
        return SetLiteral(tuple(items), _span(meta))

    def ip_element(self, meta: Meta, items: list[Any]) -> IpLiteral:
        return IpLiteral(_octets(items[0]), _span(meta))

    def cidr_element(self, meta: Meta, items: list[Any]) -> CidrLiteral:
        return CidrLiteral(_octets(items[0]), int(items[1]), _span(meta))

    def ip_range_element(self, meta: Meta, items: list[Any]) -> IpRangeLiteral:
        return IpRangeLiteral(_octets(items[0]), _octets(items[1]), _span(meta))

    def number_element(self, meta: Meta, items: list[Any]) -> NumberLiteral:
        return NumberLiteral(int(items[0]), _span(meta))

    def num_range_element(self, meta: Meta, items: list[Any]) -> NumberRangeLiteral:
        return NumberRangeLiteral(int(items[0]), int(items[1]), _span(meta))

    def ref_element(self, meta: Meta, items: list[Any]) -> ReferenceLiteral:
        return ReferenceLiteral(str(items[0])[1:], _span(meta))
