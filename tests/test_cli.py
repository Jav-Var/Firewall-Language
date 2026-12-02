from pathlib import Path

from pytest import MonkeyPatch
from typer.testing import CliRunner

from fwl.cli import app

runner = CliRunner()


def test_check_valid_example(examples_dir: Path) -> None:
    result = runner.invoke(app, ["check", str(examples_dir / "server.fwl")])
    assert result.exit_code == 0
    assert result.stdout == ""


def test_check_reports_semantic_error(examples_dir: Path) -> None:
    invalid = examples_dir / "invalid" / "e001_undefined.fwl"
    result = runner.invoke(app, ["check", str(invalid)])
    assert result.exit_code == 1
    assert "E001" in result.output + result.stderr


def test_compile_writes_golden_to_stdout(examples_dir: Path, golden_dir: Path) -> None:
    expected = (golden_dir / "server.nft").read_text(encoding="utf-8")
    result = runner.invoke(app, ["compile", str(examples_dir / "server.fwl")])
    assert result.exit_code == 0
    assert result.stdout == expected


def test_compile_writes_output_file(
    tmp_path: Path, examples_dir: Path, golden_dir: Path
) -> None:
    output = tmp_path / "rules.nft"
    result = runner.invoke(
        app, ["compile", str(examples_dir / "server.fwl"), "-o", str(output)]
    )
    assert result.exit_code == 0
    assert output.read_text(encoding="utf-8") == (golden_dir / "server.nft").read_text(
        encoding="utf-8"
    )


def test_compile_custom_family_and_table(examples_dir: Path) -> None:
    result = runner.invoke(
        app,
        [
            "compile",
            str(examples_dir / "server.fwl"),
            "--family",
            "inet",
            "--table",
            "firewall",
        ],
    )
    assert result.exit_code == 0
    assert "table inet firewall {" in result.stdout
    assert "meta nfproto ipv4" in result.stdout


def test_compile_verify_without_output_prints_rules(
    monkeypatch: MonkeyPatch, examples_dir: Path, golden_dir: Path
) -> None:
    monkeypatch.setattr("fwl.cli._verify", lambda path: None)
    result = runner.invoke(
        app, ["compile", str(examples_dir / "server.fwl"), "--verify"]
    )
    assert result.exit_code == 0
    assert result.stdout == (golden_dir / "server.nft").read_text(encoding="utf-8")


def test_compile_verify_writes_output_file(
    monkeypatch: MonkeyPatch, tmp_path: Path, examples_dir: Path, golden_dir: Path
) -> None:
    monkeypatch.setattr("fwl.cli._verify", lambda path: None)
    output = tmp_path / "rules.nft"
    result = runner.invoke(
        app,
        ["compile", str(examples_dir / "server.fwl"), "-o", str(output), "--verify"],
    )
    assert result.exit_code == 0
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == (golden_dir / "server.nft").read_text(
        encoding="utf-8"
    )


def test_analyze_reports_analysis_warnings(examples_dir: Path) -> None:
    result = runner.invoke(app, ["analyze", str(examples_dir / "warnings.fwl")])
    assert result.exit_code == 0
    combined = result.output + result.stderr
    assert "W001" in combined
    assert "W002" in combined
    assert "W003" in combined


def test_strict_turns_warnings_into_exit_code_two(examples_dir: Path) -> None:
    result = runner.invoke(
        app, ["analyze", str(examples_dir / "warnings.fwl"), "--strict"]
    )
    assert result.exit_code == 2
    assert "error W001" in result.output + result.stderr


def test_analyze_does_not_report_backend_warnings(tmp_path: Path) -> None:
    source = (
        "chain input policy deny { "
        "allow (tcp and from 10.0.0.1) or (udp and from 10.0.0.2) rate 1/second; }"
    )
    path = tmp_path / "rate.fwl"
    path.write_text(source, encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(path)])
    assert result.exit_code == 0
    assert "W004" not in result.output + result.stderr
