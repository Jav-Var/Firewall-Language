"""Generador de texto nftables a partir del IR normalizado."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from fwl.backends.base import Capabilities
from fwl.diagnostics import Diagnostic, Severity, Span
from fwl.intervals import IntervalSet
from fwl.ir import FIELD_BITS, Chain, Cube, Field, Policy, Rule, Verdict

PROTOCOL_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}
STATE_ORDER = ("new", "established", "related", "invalid")
VERDICTS = {
    Verdict.ALLOW: "accept",
    Verdict.DENY: "drop",
    Verdict.REJECT: "reject",
}
TCP = IntervalSet.from_ranges([(6, 6)])
UDP = IntervalSet.from_ranges([(17, 17)])
TCP_OR_UDP = IntervalSet.from_ranges([(6, 6), (17, 17)])


def _join_set(elements: list[str]) -> str:
    """Formatea elementos de un conjunto nftables."""
    if not elements:
        return "{}"
    if len(elements) == 1:
        return elements[0]
    return "{ " + ", ".join(elements) + " }"


def _format_address_range(low: int, high: int) -> str:
    """Escribe una IP, un CIDR alineado o un rango de direcciones."""
    start = str(ipaddress.IPv4Address(low))
    if low == high:
        return start
    size = high - low + 1
    if size & (size - 1) == 0 and low % size == 0:
        prefix = 32 - (size.bit_length() - 1)
        return f"{start}/{prefix}"
    end = str(ipaddress.IPv4Address(high))
    return f"{start}-{end}"


def _format_address_set(values: IntervalSet) -> str:
    """Formatea un conjunto de direcciones IPv4."""
    return _join_set([_format_address_range(low, high) for low, high in values])


def _format_port_set(values: IntervalSet) -> str:
    """Formatea un conjunto de puertos."""
    elements = [str(low) if low == high else f"{low}-{high}" for low, high in values]
    return _join_set(elements)


def _protocol_names(values: IntervalSet) -> list[str] | None:
    """Devuelve nombres de protocolo si todos los intervalos son singletons conocidos."""
    names: list[str] = []
    for low, high in values:
        if low != high or low not in PROTOCOL_NAMES:
            return None
        names.append(PROTOCOL_NAMES[low])
    return names


def _protocol_elements(values: IntervalSet) -> list[str]:
    """Formatea los elementos de un conjunto de protocolos."""
    names = _protocol_names(values)
    if names is not None:
        return names
    return [str(low) if low == high else f"{low}-{high}" for low, high in values]


def _protocol_expression(values: IntervalSet) -> str | None:
    """Devuelve la comparación de protocolo más corta, o `None` si es completa."""
    if values == IntervalSet.full(8):
        return None
    positive = _protocol_elements(values)
    negative_values = values.complement(8)
    negative = _protocol_elements(negative_values) if not negative_values.is_empty() else None
    if negative is not None and len(negative) < len(positive):
        operator, elements = "!=", negative
    else:
        operator, elements = "", positive
    prefix = "ip protocol" if not operator else f"ip protocol {operator}"
    if len(elements) == 1:
        return f"{prefix} {elements[0]}"
    return f"{prefix} {{ {', '.join(elements)} }}"


def _field_expression(field: Field, values: IntervalSet) -> str:
    """Devuelve el conjunto o su complemento, eligiendo la forma más corta."""
    complement = values.complement(FIELD_BITS[field])
    if len(complement) < len(values):
        operator = "!="
        chosen = complement
    else:
        operator = ""
        chosen = values
    if field in (Field.SRC, Field.DST):
        formatted = _format_address_set(chosen)
    else:
        formatted = _format_port_set(chosen)
    return f"{operator} {formatted}" if operator else formatted


def _emit_states(states: frozenset[str]) -> str | None:
    """Formatea la sentencia `ct state`."""
    ordered = [state for state in STATE_ORDER if state in states]
    if not ordered:
        return None
    if len(ordered) == 1:
        return f"ct state {ordered[0]}"
    return "ct state { " + ", ".join(ordered) + " }"


def _emit_cube(cube: Cube, rule: Rule, family: str) -> str:
    """Convierte un cubo y sus extras en una regla nftables."""
    parts: list[str] = []
    if family == "inet":
        parts.append("meta nfproto ipv4")
    full_ports = {
        Field.SPORT: IntervalSet.full(FIELD_BITS[Field.SPORT]),
        Field.DPORT: IntervalSet.full(FIELD_BITS[Field.DPORT]),
    }
    ports = [
        (name, cube.get(name))
        for name in (Field.SPORT, Field.DPORT)
        if cube.get(name) != full_ports[name]
    ]
    protocol_prefix: str | None = None
    if ports:
        if cube.proto == TCP:
            protocol_prefix = "tcp"
        elif cube.proto == UDP:
            protocol_prefix = "udp"
        elif cube.proto == TCP_OR_UDP:
            parts.append("meta l4proto { tcp, udp }")
        else:
            protocol_expression = _protocol_expression(cube.proto)
            if protocol_expression is not None:
                parts.append(protocol_expression)
        for name, values in ports:
            expression = _field_expression(name, values)
            if protocol_prefix is not None:
                parts.append(f"{protocol_prefix} {name.value} {expression}")
            else:
                parts.append(f"th {name.value} {expression}")
    else:
        protocol_expression = _protocol_expression(cube.proto)
        if protocol_expression is not None:
            parts.append(protocol_expression)

    for name, keyword in ((Field.SRC, "ip saddr"), (Field.DST, "ip daddr")):
        if cube.get(name) != IntervalSet.full(FIELD_BITS[name]):
            parts.append(f"{keyword} {_field_expression(name, cube.get(name))}")

    states = _emit_states(rule.extras.states)
    if states is not None:
        parts.append(states)
    if rule.extras.rate is not None:
        amount, unit = rule.extras.rate
        parts.append(f"limit rate {amount}/{unit}")
    if rule.extras.log:
        if rule.extras.log_prefix is None:
            parts.append("log")
        else:
            parts.append(f'log prefix "{rule.extras.log_prefix}"')
    if rule.extras.count:
        parts.append("counter")
    parts.append(VERDICTS[rule.verdict])
    return " ".join(parts)


def _emit_chain(chain: Chain, family: str) -> list[str]:
    """Genera las líneas de una cadena nftables."""
    lines = [
        f"  chain {chain.name} {{",
        f"    type filter hook {chain.name} priority 0; policy {VERDICTS[chain.policy]};",
    ]
    for rule in chain.rules:
        for cube in rule.cubes:
            if cube.is_empty():
                continue
            lines.append(f"    {_emit_cube(cube, rule, family)}")
    lines.append("  }")
    return lines


@dataclass(frozen=True)
class NftBackend:
    """Backend que genera texto nftables."""

    table: str = "fwl"
    family: str = "ip"
    name: str = "nft"
    capabilities: Capabilities = field(
        default_factory=lambda: Capabilities(True, True, True, True, True, True)
    )

    def emit(self, policy: Policy) -> str:
        """Genera el archivo completo de nftables."""
        lines = [
            f"add table {self.family} {self.table}",
            f"delete table {self.family} {self.table}",
            f"table {self.family} {self.table} {{",
        ]
        for chain in policy.chains:
            lines.extend(_emit_chain(chain, self.family))
        lines.append("}")
        return "\n".join(lines) + "\n"


def emit(policy: Policy, table: str = "fwl", family: str = "ip") -> str:
    """Genera nftables con la tabla y familia indicadas."""
    return NftBackend(table=table, family=family).emit(policy)


def rate_warnings(policy: Policy) -> tuple[Diagnostic, ...]:
    """Avisa de que cada cubo con `rate` tendrá su propio límite."""
    diagnostics: list[Diagnostic] = []
    for chain in policy.chains:
        for rule in chain.rules:
            if rule.extras.rate is not None and len(rule.cubes) > 1:
                diagnostics.append(
                    Diagnostic(
                        code="W004",
                        severity=Severity.WARNING,
                        message=(
                            f"rule with rate expands to {len(rule.cubes)} nftables rules; "
                            "each one gets its own limit"
                        ),
                        span=Span(rule.line, rule.column),
                        hint="split the rule if a single shared limit is required",
                    )
                )
    return tuple(diagnostics)
