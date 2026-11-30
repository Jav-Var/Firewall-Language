from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from fwl.diagnostics import Diagnostic
from fwl.evaluator import Packet, eval_pred, rule_matches
from fwl.intervals import IntervalSet
from fwl.ir import And, Extras, Field, Match, Not, Or, Policy, Pred, Rule, Verdict
from fwl.lowering import lower_program
from fwl.normalize import normalize_policy, normalize_rule
from fwl.parser import parse_source
from fwl.semantics import validate_program


@st.composite
def predicate_and_packet(draw: st.DrawFn) -> tuple[Pred, Packet]:
    atoms: list[Match] = []
    for _ in range(draw(st.integers(min_value=1, max_value=4))):
        field = draw(st.sampled_from(list(Field)))
        low = draw(st.integers(min_value=0, max_value=7))
        high = draw(st.integers(min_value=low, max_value=7))
        atoms.append(Match(field, IntervalSet.from_ranges([(low, high)])))
    predicate: Pred = atoms[0]
    for atom in atoms[1:]:
        if draw(st.booleans()):
            predicate = And((predicate, atom))
        else:
            predicate = Or((predicate, atom))
    if draw(st.booleans()):
        predicate = Not(predicate)
    packet = Packet(
        proto=draw(st.integers(min_value=0, max_value=7)),
        src=draw(st.integers(min_value=0, max_value=7)),
        dst=draw(st.integers(min_value=0, max_value=7)),
        sport=draw(st.integers(min_value=0, max_value=7)),
        dport=draw(st.integers(min_value=0, max_value=7)),
    )
    return predicate, packet


@given(predicate_and_packet())
def test_normalization_preserves_meaning(data: tuple[Pred, Packet]) -> None:
    predicate, packet = data
    rule = Rule(predicate, Verdict.ALLOW, Extras(), 1)
    normalized, diagnostic = normalize_rule(rule)
    assert diagnostic is None
    assert eval_pred(predicate, packet) == rule_matches(normalized, packet)


def _normalize_source(source: str) -> tuple[Policy, tuple[Diagnostic, ...]]:
    program, parse_diagnostics = parse_source(source)
    assert program is not None
    assert parse_diagnostics == ()
    validated, semantic_diagnostics = validate_program(program)
    assert semantic_diagnostics == ()
    policy, diagnostics = normalize_policy(lower_program(validated))
    return policy, diagnostics


def test_protocol_alternatives_are_fused() -> None:
    source = "chain input policy deny { allow (tcp or udp) and dport 53; }"
    policy, diagnostics = _normalize_source(source)
    assert diagnostics == ()
    rule = policy.chains[0].rules[0]
    assert len(rule.cubes) == 1
    assert rule.cubes[0].proto.contains(6)
    assert rule.cubes[0].proto.contains(17)


def test_unsatisfiable_rule_has_no_cubes() -> None:
    source = "chain input policy deny { allow tcp and udp; }"
    policy, diagnostics = _normalize_source(source)
    assert diagnostics == ()
    assert policy.chains[0].rules[0].cubes == ()


def test_complex_rule_reports_e009(examples_dir: Path) -> None:
    source = (examples_dir / "invalid" / "e009_complex.fwl").read_text(encoding="utf-8")
    program, parse_diagnostics = parse_source(source)
    assert program is not None
    assert parse_diagnostics == ()
    validated, semantic_diagnostics = validate_program(program)
    assert semantic_diagnostics == ()
    _, diagnostics = normalize_policy(lower_program(validated))
    assert [item.code for item in diagnostics] == ["E009"]
