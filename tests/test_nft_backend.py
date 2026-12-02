from pathlib import Path
from typing import Any

from fwl.backends.base import Capabilities, check_capabilities
from fwl.diagnostics import Severity
from fwl.pipeline import CompileOptions, compile_source


def _output(source: str, **options: Any) -> str:
    result = compile_source(source, CompileOptions(**options))
    assert result.output is not None
    return result.output


def test_server_matches_golden(examples_dir: Path, golden_dir: Path) -> None:
    source = (examples_dir / "server.fwl").read_text(encoding="utf-8")
    expected = (golden_dir / "server.nft").read_text(encoding="utf-8")
    assert compile_source(source).output == expected


def test_address_sets_use_cidr_and_ranges() -> None:
    source = (
        "chain input policy deny { "
        "allow from { 10.0.0.1-10.0.0.9, 192.168.0.0/16, 8.8.8.8 }; }"
    )
    output = _output(source)
    assert "ip saddr { 8.8.8.8, 10.0.0.1-10.0.0.9, 192.168.0.0/16 }" in output


def test_negation_uses_shorter_complement() -> None:
    source = "chain input policy deny { allow icmp and not from 10.0.0.0/8; }"
    output = _output(source)
    assert "ip protocol icmp ip saddr != 10.0.0.0/8" in output


def test_port_negation_and_protocol_statement() -> None:
    source = "chain input policy deny { allow tcp and not dport 80; }"
    output = _output(source)
    assert "tcp dport != 80 accept" in output


def test_family_and_table_are_configurable() -> None:
    output = _output("chain input policy allow { allow; }", family="inet", table="custom")
    assert output.startswith("add table inet custom\ndelete table inet custom\n")
    assert "table inet custom {" in output


def test_inet_rules_are_restricted_to_ipv4() -> None:
    source = "chain input policy allow { allow tcp and dport 80; allow; }"
    output = _output(source, family="inet")
    assert "meta nfproto ipv4 tcp dport 80 accept" in output
    assert "meta nfproto ipv4 accept" in output


def test_ip_rules_do_not_emit_nfproto() -> None:
    output = _output("chain input policy allow { allow tcp and dport 80; }")
    assert "meta nfproto" not in output


def test_rate_warning_is_emitted_for_several_cubes() -> None:
    source = (
        "chain input policy deny { "
        "allow (tcp and from 10.0.0.1) or (udp and from 10.0.0.2) rate 1/second; }"
    )
    result = compile_source(source)
    codes = [item.code for item in result.diagnostics]
    assert "W004" in codes
    assert result.diagnostics[codes.index("W004")].severity is Severity.WARNING


def test_capabilities_report_e100() -> None:
    source = "chain input policy deny { allow state new log count; reject tcp; }"
    result = compile_source(source)
    assert result.policy is not None
    capabilities = Capabilities(False, False, False, False, False, False)
    diagnostics = check_capabilities(result.policy, capabilities)
    assert {item.code for item in diagnostics} == {"E100"}
    assert len(diagnostics) == 5
