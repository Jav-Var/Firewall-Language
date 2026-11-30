import shutil
import subprocess
from pathlib import Path

import pytest

from fwl.pipeline import compile_source

pytestmark = pytest.mark.skipif(
    shutil.which("nft") is None or shutil.which("unshare") is None,
    reason="nft and unshare are required",
)


@pytest.mark.parametrize("name", ["server.fwl", "warnings.fwl"])
def test_generated_rules_pass_nft_check(
    tmp_path: Path, examples_dir: Path, name: str
) -> None:
    source = (examples_dir / name).read_text(encoding="utf-8")
    result = compile_source(source)
    assert result.output is not None
    rules_path = tmp_path / "rules.nft"
    rules_path.write_text(result.output, encoding="utf-8")
    completed = subprocess.run(
        ["unshare", "-rn", "nft", "-c", "-f", str(rules_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
