from pathlib import Path

from fwl.ast_nodes import (
    AndAtom,
    MatchAtom,
    NotAtom,
    OrAtom,
    ProtocolAtom,
    SetLiteral,
)
from fwl.diagnostics import Severity
from fwl.ir import Field, Verdict
from fwl.parser import parse_source

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _read(name: str) -> str:
    return (EXAMPLES / name).read_text(encoding="utf-8")


def test_server_example_parses() -> None:
    program, diagnostics = parse_source(_read("server.fwl"))
    assert diagnostics == ()
    assert program is not None
    assert len(program.definitions) == 6
    assert [chain.name for chain in program.chains] == ["input", "output", "forward"]
    assert program.chains[0].policy is Verdict.DENY
    assert len(program.chains[0].rules) == 10


def test_boolean_structure_and_positions() -> None:
    source = "chain input policy allow { allow tcp and (udp or not icmp); }"
    program, diagnostics = parse_source(source)
    assert diagnostics == ()
    assert program is not None
    rule = program.chains[0].rules[0]
    condition = rule.condition
    assert isinstance(condition, AndAtom)
    assert isinstance(condition.operands[0], ProtocolAtom)
    assert isinstance(condition.operands[1], OrAtom)
    assert isinstance(condition.operands[1].operands[1], NotAtom)
    assert rule.span.line == 1
    assert rule.span.column == 28


def test_set_and_modifiers_parse() -> None:
    source = (
        "chain output policy allow { "
        'deny from { 10.0.0.0/8, 192.168.1.1-192.168.1.9 } '
        'state new, related rate 5/minute log "x" count; }'
    )
    program, diagnostics = parse_source(source)
    assert diagnostics == ()
    assert program is not None
    rule = program.chains[0].rules[0]
    assert isinstance(rule.condition, MatchAtom)
    assert rule.condition.field is Field.SRC
    assert isinstance(rule.condition.values, SetLiteral)
    assert len(rule.modifiers) == 4


def test_syntax_error_reports_e000_with_position() -> None:
    program, diagnostics = parse_source("chain input policy allow { allow from ; }")
    assert program is None
    assert len(diagnostics) == 1
    diagnostic = diagnostics[0]
    assert diagnostic.code == "E000"
    assert diagnostic.severity is Severity.ERROR
    assert diagnostic.span.line == 1
    assert diagnostic.span.column == 39
    assert "unexpected token" in diagnostic.message


def test_unclosed_brace_reports_e000_at_end_of_input() -> None:
    source = "chain input policy allow { allow;"
    program, diagnostics = parse_source(source)
    assert program is None
    assert len(diagnostics) == 1
    diagnostic = diagnostics[0]
    assert diagnostic.code == "E000"
    assert diagnostic.severity is Severity.ERROR
    assert diagnostic.span.line == 1
    assert diagnostic.span.column == len(source)
    assert "unexpected token" in diagnostic.message
