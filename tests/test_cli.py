from pathlib import Path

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


def test_compile_rejects_unknown_target(examples_dir: Path) -> None:
    result = runner.invoke(
        app, ["compile", str(examples_dir / "server.fwl"), "--target", "bpf"]
    )
    assert result.exit_code == 1
    assert "E100" in result.output + result.stderr
