from pathlib import Path

import pytest

from fwl.parser import parse_source
from fwl.semantics import validate_program

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "invalid"


def _diagnostics(name: str) -> tuple[str, ...]:
    source = (EXAMPLES / name).read_text(encoding="utf-8")
    program, parse_diagnostics = parse_source(source)
    if program is None:
        return tuple(item.code for item in parse_diagnostics)
    _, diagnostics = validate_program(program)
    return tuple(item.code for item in diagnostics)


@pytest.mark.parametrize(
    ("filename", "code"),
    [
        ("e000_syntax.fwl", "E000"),
        ("e001_undefined.fwl", "E001"),
        ("e002_duplicate_define.fwl", "E002"),
        ("e003_type_mismatch.fwl", "E003"),
        ("e004_out_of_range.fwl", "E004"),
        ("e005_zero_rate.fwl", "E005"),
        ("e006_duplicate_chain.fwl", "E006"),
        ("e007_bad_log_prefix.fwl", "E007"),
        ("e008_reserved_name.fwl", "E008"),
    ],
)
def test_invalid_examples_report_their_code(filename: str, code: str) -> None:
    assert code in _diagnostics(filename)


def test_valid_program_has_no_diagnostics() -> None:
    source = (EXAMPLES.parent / "server.fwl").read_text(encoding="utf-8")
    program, parse_diagnostics = parse_source(source)
    assert program is not None
    assert parse_diagnostics == ()
    validated, diagnostics = validate_program(program)
    assert diagnostics == ()
    assert len(validated.chains[0].rules) == 10


def test_definition_after_use_is_undefined() -> None:
    source = """
chain input policy deny { allow from $LAN; }
define LAN = 10.0.0.0/8;
"""
    program, parse_diagnostics = parse_source(source)
    assert program is not None
    assert parse_diagnostics == ()
    _, diagnostics = validate_program(program)
    assert [item.code for item in diagnostics] == ["E001"]


def test_rate_is_only_allowed_for_allow_verdicts() -> None:
    for verdict in ("deny", "reject"):
        source = f"chain input policy deny {{ {verdict} rate 5/minute; }}"
        program, parse_diagnostics = parse_source(source)
        assert program is not None
        assert parse_diagnostics == ()
        _, diagnostics = validate_program(program)
        assert [item.code for item in diagnostics] == ["E010"]

    source = "chain input policy deny { allow rate 5/minute; }"
    program, parse_diagnostics = parse_source(source)
    assert program is not None
    assert parse_diagnostics == ()
    _, diagnostics = validate_program(program)
    assert diagnostics == ()


def test_mixed_set_and_host_bits_are_rejected() -> None:
    sources = (
        "define MIX = { 10.0.0.1, 80 };",
        "chain input policy deny { allow from 10.0.0.1/8; }",
    )
    for source in sources:
        program, parse_diagnostics = parse_source(source)
        assert program is not None
        assert parse_diagnostics == ()
        _, diagnostics = validate_program(program)
        expected = "E003" if "MIX" in source else "E004"
        assert expected in [item.code for item in diagnostics]
