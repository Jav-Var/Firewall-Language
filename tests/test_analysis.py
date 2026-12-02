import ipaddress
import re
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from fwl.diagnostics import render_diagnostics
from fwl.evaluator import Packet, eval_pred
from fwl.ir import Chain, Rule
from fwl.pipeline import compile_source

PACKET_PATTERN = re.compile(
    r"example packet proto=(\d+) src=([\d.]+) dst=([\d.]+) "
    r"sport=(\d+) dport=(\d+)"
)
PRIOR_RULE_PATTERN = re.compile(r"with rule (\d+)")
ADDRESSES = (
    ("10.0.0.0/8", 10 << 24, 1 << 24),
    ("192.168.0.0/16", 192 << 24 | 168 << 16, 1 << 16),
    ("127.0.0.0/8", 127 << 24, 1 << 24),
)


def _packet_from_message(message: str) -> Packet:
    match = PACKET_PATTERN.search(message)
    assert match is not None
    return Packet(
        proto=int(match.group(1)),
        src=int(ipaddress.IPv4Address(match.group(2))),
        dst=int(ipaddress.IPv4Address(match.group(3))),
        sport=int(match.group(4)),
        dport=int(match.group(5)),
    )


def _rule_at_line(chain: Chain, line: int) -> Rule:
    return next(rule for rule in chain.rules if rule.line == line)


def test_warnings_example_matches_golden(examples_dir: Path, golden_dir: Path) -> None:
    source = (examples_dir / "warnings.fwl").read_text(encoding="utf-8")
    result = compile_source(source)
    expected = (golden_dir / "warnings.txt").read_text(encoding="utf-8")
    assert render_diagnostics(result.diagnostics, source, "<input>") == expected.rstrip("\n")


def test_server_reports_expected_conflicts(examples_dir: Path) -> None:
    source = (examples_dir / "server.fwl").read_text(encoding="utf-8")
    result = compile_source(source)
    assert [item.code for item in result.diagnostics] == ["W002", "W002", "W002"]
    messages = [item.message for item in result.diagnostics]
    assert "with rule 3 (deny vs allow)" in messages[0]
    assert "with rule 2 (allow vs deny)" in messages[1]
    assert "with rule 2 (allow vs reject)" in messages[2]


def test_w002_example_uses_minimum_intersection_values() -> None:
    source = "chain input policy deny { allow from 10.0.0.0/8; deny tcp and dport 22; }"
    result = compile_source(source)
    diagnostic = next(item for item in result.diagnostics if item.code == "W002")
    assert (
        "example packet proto=6 src=10.0.0.0 dst=0.0.0.0 sport=0 dport=22"
        in diagnostic.message
    )


def test_w002_examples_belong_to_both_rules(examples_dir: Path) -> None:
    source = (examples_dir / "warnings.fwl").read_text(encoding="utf-8")
    result = compile_source(source)
    assert result.policy is not None
    chain = result.policy.chains[0]
    for diagnostic in result.diagnostics:
        if diagnostic.code != "W002":
            continue
        prior_match = PRIOR_RULE_PATTERN.search(diagnostic.message)
        assert prior_match is not None
        prior = chain.rules[int(prior_match.group(1)) - 1]
        current = _rule_at_line(chain, diagnostic.span.line)
        packet = _packet_from_message(diagnostic.message)
        assert eval_pred(prior.pred, packet)
        assert eval_pred(current.pred, packet)


def test_shadowed_rule_is_never_the_first_match(examples_dir: Path) -> None:
    source = (examples_dir / "warnings.fwl").read_text(encoding="utf-8")
    result = compile_source(source)
    assert result.policy is not None
    chain = result.policy.chains[0]
    shadowed = [
        item.span.line for item in result.diagnostics if item.code == "W001"
    ]
    assert shadowed == [3]
    shadowed_rule = _rule_at_line(chain, shadowed[0])
    shadowed_index = chain.rules.index(shadowed_rule) + 1
    for proto in (1, 6, 17):
        for dport in (1, 22, 23, 1024):
            for address in ("10.1.0.1", "10.0.0.1", "127.0.0.1"):
                packet = Packet(
                    proto=proto,
                    src=int(ipaddress.IPv4Address(address)),
                    dst=0,
                    sport=0,
                    dport=dport,
                )
                first_match = next(
                    (
                        index
                        for index, rule in enumerate(chain.rules, start=1)
                        if eval_pred(rule.pred, packet)
                    ),
                    None,
                )
                assert first_match != shadowed_index


def _shadowing_case() -> st.SearchStrategy[tuple[str, Packet]]:
    @st.composite
    def generate(draw: st.DrawFn) -> tuple[str, Packet]:
        cidr, base, size = draw(st.sampled_from(ADDRESSES))
        protocol = draw(st.sampled_from(("tcp", "udp")))
        port = draw(st.integers(min_value=0, max_value=1023))
        source = (
            "chain input policy deny {\n"
            f"  allow from {cidr};\n"
            f"  deny {protocol} and from {cidr} and dport {port};\n"
            "}\n"
        )
        packet = Packet(
            proto={"tcp": 6, "udp": 17}[protocol],
            src=base + draw(st.integers(min_value=0, max_value=size - 1)),
            dst=draw(st.integers(min_value=0, max_value=(1 << 32) - 1)),
            sport=draw(st.integers(min_value=0, max_value=(1 << 16) - 1)),
            dport=port,
        )
        return source, packet

    return generate()


@settings(max_examples=30, deadline=None)
@given(_shadowing_case())
def test_z3_shadowing_matches_random_packets(data: tuple[str, Packet]) -> None:
    source, packet = data
    result = compile_source(source)
    assert result.policy is not None
    chain = result.policy.chains[0]
    shadowed_lines = [item.span.line for item in result.diagnostics if item.code == "W001"]
    assert shadowed_lines == [3]
    shadowed_rule = _rule_at_line(chain, shadowed_lines[0])
    assert eval_pred(shadowed_rule.pred, packet)
    first_match = next(
        (
            index
            for index, rule in enumerate(chain.rules, start=1)
            if eval_pred(rule.pred, packet)
        ),
        None,
    )
    assert first_match == 1


def test_unsatisfiable_rule_is_not_emitted(examples_dir: Path) -> None:
    source = (examples_dir / "warnings.fwl").read_text(encoding="utf-8")
    result = compile_source(source)
    assert result.output is not None
    assert len([line for line in result.output.splitlines() if " accept" in line]) == 2
    assert len([line for line in result.output.splitlines() if line.strip().endswith(" drop")]) == 2
