"""Resolución de nombres, tipos y rangos del AST de FWL."""

from __future__ import annotations

from fwl.ast_nodes import (
    AndAtom,
    AndCondition,
    ChainDeclaration,
    CidrLiteral,
    Condition,
    CountModifier,
    DefineDeclaration,
    IpLiteral,
    IpRangeLiteral,
    LogModifier,
    MatchAtom,
    MatchCondition,
    Modifier,
    NotCondition,
    NumberLiteral,
    NumberRangeLiteral,
    OrAtom,
    OrCondition,
    Program,
    ProtocolAtom,
    ProtocolCondition,
    RateModifier,
    ResolvedSet,
    SetElement,
    SetKind,
    SetLiteral,
    SourceRule,
    StateModifier,
    ValidatedChain,
    ValidatedCondition,
    ValidatedProgram,
    ValidatedRule,
)
from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.intervals import IntervalSet
from fwl.ir import Extras, Field, Verdict

RESERVED_WORDS = frozenset(
    {
        "define",
        "chain",
        "policy",
        "allow",
        "deny",
        "reject",
        "tcp",
        "udp",
        "icmp",
        "from",
        "to",
        "sport",
        "dport",
        "and",
        "or",
        "not",
        "state",
        "rate",
        "log",
        "count",
        "input",
        "output",
        "forward",
    }
)

Octets = tuple[int, int, int, int]

ResolvedElement = tuple[SetKind, IntervalSet]


def _error(code: str, message: str, span: Span, hint: str | None = None) -> Diagnostic:
    """Construye un diagnóstico de error con el código indicado."""
    return Diagnostic(code, Severity.ERROR, message, span, hint)


def _ip_value(octets: Octets) -> int:
    """Convierte cuatro octetos en un entero de 32 bits."""
    return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]


def _valid_octets(octets: Octets, span: Span, diagnostics: list[Diagnostic]) -> bool:
    """Valida que todos los octetos estén entre 0 y 255."""
    for octet in octets:
        if not 0 <= octet <= 255:
            diagnostics.append(
                _error("E004", f"IPv4 octet {octet} is out of range", span)
            )
            return False
    return True


def _valid_port(value: int, span: Span, diagnostics: list[Diagnostic]) -> bool:
    """Valida que un puerto esté entre 0 y 65535."""
    if not 0 <= value <= 65535:
        diagnostics.append(_error("E004", f"port {value} is out of range", span))
        return False
    return True


def _resolve_element(
    element: SetElement,
    definitions: dict[str, ResolvedSet],
    diagnostics: list[Diagnostic],
) -> ResolvedElement | None:
    """Resuelve un elemento de conjunto a su tipo e intervalos."""
    if isinstance(element, IpLiteral):
        if not _valid_octets(element.octets, element.span, diagnostics):
            return None
        value = _ip_value(element.octets)
        return SetKind.ADDRESS, IntervalSet.from_ranges([(value, value)])
    if isinstance(element, CidrLiteral):
        if not _valid_octets(element.octets, element.span, diagnostics):
            return None
        if not 0 <= element.prefix <= 32:
            diagnostics.append(
                _error("E004", f"CIDR prefix {element.prefix} is out of range", element.span)
            )
            return None
        value = _ip_value(element.octets)
        host_mask = (1 << (32 - element.prefix)) - 1
        if value & host_mask:
            diagnostics.append(
                _error(
                    "E004",
                    f"CIDR base {'.'.join(str(part) for part in element.octets)} "
                    "has non-zero host bits",
                    element.span,
                    hint="use the network address as the base",
                )
            )
            return None
        size = host_mask + 1
        return SetKind.ADDRESS, IntervalSet.from_ranges([(value, value + size - 1)])
    if isinstance(element, IpRangeLiteral):
        if not _valid_octets(element.start, element.span, diagnostics):
            return None
        if not _valid_octets(element.end, element.span, diagnostics):
            return None
        start = _ip_value(element.start)
        end = _ip_value(element.end)
        if start > end:
            diagnostics.append(
                _error(
                    "E004",
                    "address range lower bound is greater than upper bound",
                    element.span,
                )
            )
            return None
        return SetKind.ADDRESS, IntervalSet.from_ranges([(start, end)])
    if isinstance(element, NumberLiteral):
        if not _valid_port(element.value, element.span, diagnostics):
            return None
        return SetKind.PORT, IntervalSet.from_ranges([(element.value, element.value)])
    if isinstance(element, NumberRangeLiteral):
        if not _valid_port(element.start, element.span, diagnostics):
            return None
        if not _valid_port(element.end, element.span, diagnostics):
            return None
        if element.start > element.end:
            diagnostics.append(
                _error("E004", "port range lower bound is greater than upper bound", element.span)
            )
            return None
        return SetKind.PORT, IntervalSet.from_ranges([(element.start, element.end)])
    resolved = definitions.get(element.name)
    if resolved is None:
        diagnostics.append(
            _error(
                "E001",
                f"undefined name '${element.name}'",
                element.span,
                hint="define it before use",
            )
        )
        return None
    return resolved.kind, resolved.values


def _resolve_set(
    values: SetLiteral,
    definitions: dict[str, ResolvedSet],
    diagnostics: list[Diagnostic],
) -> ResolvedSet | None:
    """Resuelve un conjunto completo y comprueba que sus tipos sean homogéneos."""
    kinds: set[SetKind] = set()
    intervals: list[IntervalSet] = []
    for element in values.elements:
        resolved = _resolve_element(element, definitions, diagnostics)
        if resolved is None:
            continue
        kind, element_values = resolved
        kinds.add(kind)
        intervals.append(element_values)
    if len(kinds) > 1:
        diagnostics.append(
            _error("E003", "set mixes address and port values", values.span)
        )
        return None
    if not kinds or not intervals:
        return None
    union = IntervalSet.from_ranges(())
    for interval_set in intervals:
        union = union.union(interval_set)
    return ResolvedSet(next(iter(kinds)), union, values.span)


def _validate_condition(
    condition: Condition,
    definitions: dict[str, ResolvedSet],
    diagnostics: list[Diagnostic],
) -> ValidatedCondition | None:
    """Valida una condición y comprueba los tipos de sus conjuntos."""
    if isinstance(condition, ProtocolAtom):
        return ProtocolCondition(condition.protocol, condition.span)
    if isinstance(condition, MatchAtom):
        values = _resolve_set(condition.values, definitions, diagnostics)
        if values is None:
            return None
        expected = (
            SetKind.ADDRESS
            if condition.field in (Field.SRC, Field.DST)
            else SetKind.PORT
        )
        if values.kind is not expected:
            diagnostics.append(
                _error(
                    "E003",
                    f"{expected.value} set expected by {condition.field.value}, "
                    f"got {values.kind.value} set",
                    condition.span,
                )
            )
            return None
        return MatchCondition(condition.field, values, condition.span)
    if isinstance(condition, (AndAtom, OrAtom)):
        operands: list[ValidatedCondition] = []
        for child in condition.operands:
            validated = _validate_condition(child, definitions, diagnostics)
            if validated is None:
                return None
            operands.append(validated)
        if isinstance(condition, AndAtom):
            return AndCondition(tuple(operands), condition.span)
        return OrCondition(tuple(operands), condition.span)
    operand = _validate_condition(condition.operand, definitions, diagnostics)
    return None if operand is None else NotCondition(operand, condition.span)


def _validate_log_prefix(modifier: LogModifier, diagnostics: list[Diagnostic]) -> None:
    """Comprueba las restricciones del prefijo de `log`."""
    prefix = modifier.prefix
    if prefix is None:
        return
    if len(prefix) > 127:
        diagnostics.append(
            _error("E007", "log prefix is longer than 127 characters", modifier.span)
        )
    elif '"' in prefix:
        diagnostics.append(
            _error("E007", "log prefix cannot contain double quotes", modifier.span)
        )
    elif "\\" in prefix:
        diagnostics.append(
            _error("E007", "log prefix cannot contain backslashes", modifier.span)
        )
    elif "\n" in prefix or "\r" in prefix:
        diagnostics.append(
            _error("E007", "log prefix cannot contain line breaks", modifier.span)
        )


def _validate_modifiers(
    modifiers: tuple[Modifier, ...],
    verdict: Verdict,
    diagnostics: list[Diagnostic],
) -> Extras:
    """Convierte los modificadores sintácticos en `Extras` validados."""
    states: set[str] = set()
    rate: tuple[int, str] | None = None
    log = False
    log_prefix: str | None = None
    count = False
    for modifier in modifiers:
        if isinstance(modifier, StateModifier):
            states.update(modifier.states)
        elif isinstance(modifier, RateModifier):
            if modifier.amount == 0:
                diagnostics.append(
                    _error("E005", "rate must be greater than zero", modifier.span)
                )
            elif verdict is not Verdict.ALLOW:
                diagnostics.append(
                    _error(
                        "E010",
                        "rate is only valid with allow verdicts",
                        modifier.span,
                        hint="use rate with allow or remove the rate modifier",
                    )
                )
            rate = (modifier.amount, modifier.unit)
        elif isinstance(modifier, LogModifier):
            _validate_log_prefix(modifier, diagnostics)
            log = True
            log_prefix = modifier.prefix
        elif isinstance(modifier, CountModifier):
            count = True
    return Extras(frozenset(states), rate, log, log_prefix, count)


def _validate_rule(
    rule: SourceRule,
    definitions: dict[str, ResolvedSet],
    diagnostics: list[Diagnostic],
) -> ValidatedRule | None:
    """Valida una regla completa."""
    condition = (
        None
        if rule.condition is None
        else _validate_condition(rule.condition, definitions, diagnostics)
    )
    if rule.condition is not None and condition is None:
        return None
    extras = _validate_modifiers(rule.modifiers, rule.verdict, diagnostics)
    return ValidatedRule(rule.verdict, condition, extras, rule.span)


def _validate_chain(
    chain: ChainDeclaration,
    definitions: dict[str, ResolvedSet],
    diagnostics: list[Diagnostic],
) -> ValidatedChain | None:
    """Valida una cadena y todas sus reglas."""
    rules: list[ValidatedRule] = []
    for rule in chain.rules:
        validated = _validate_rule(rule, definitions, diagnostics)
        if validated is not None:
            rules.append(validated)
    return ValidatedChain(chain.name, chain.policy, tuple(rules), chain.span)


def validate_program(program: Program) -> tuple[ValidatedProgram, tuple[Diagnostic, ...]]:
    """Resuelve definiciones y valida todo el programa en orden de aparición."""
    diagnostics: list[Diagnostic] = []
    definitions: dict[str, ResolvedSet] = {}
    chains: list[ValidatedChain] = []
    seen_chains: set[str] = set()
    declarations: list[DefineDeclaration | ChainDeclaration] = [
        *program.definitions,
        *program.chains,
    ]
    for declaration in sorted(declarations, key=lambda item: item.span):
        if isinstance(declaration, DefineDeclaration):
            if declaration.name in RESERVED_WORDS:
                diagnostics.append(
                    _error(
                        "E008",
                        f"'{declaration.name}' is a reserved word and cannot be used as a name",
                        declaration.span,
                    )
                )
                continue
            if declaration.name in definitions:
                diagnostics.append(
                    _error(
                        "E002",
                        f"name '{declaration.name}' is defined more than once",
                        declaration.span,
                    )
                )
                continue
            resolved = _resolve_set(declaration.values, definitions, diagnostics)
            if resolved is not None:
                definitions[declaration.name] = resolved
            continue

        if declaration.name in seen_chains:
            diagnostics.append(
                _error(
                    "E006",
                    f"chain '{declaration.name}' is declared more than once",
                    declaration.span,
                )
            )
            continue
        seen_chains.add(declaration.name)
        validated = _validate_chain(declaration, definitions, diagnostics)
        if validated is not None:
            chains.append(validated)
    return ValidatedProgram(tuple(chains)), tuple(diagnostics)
