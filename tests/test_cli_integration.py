import json
from pathlib import Path

from typer.testing import CliRunner

from zerox_iamscope.cli import app

FIXTURE = Path(__file__).parent / "fixtures" / "advanced_snapshot.json"
runner = CliRunner()


def test_cli_generates_sarif_and_remediation_artifacts(tmp_path: Path) -> None:
    sarif_path = tmp_path / "findings.sarif"
    result = runner.invoke(app, ["analyze", "--snapshot", str(FIXTURE), "--format", "sarif", "--output", str(sarif_path)])
    assert result.exit_code == 0, result.output
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    remediation_dir = tmp_path / "remediation"
    result = runner.invoke(app, ["remediate", "--snapshot", str(FIXTURE), "--output-dir", str(remediation_dir)])
    assert result.exit_code == 0, result.output
    assert (remediation_dir / "manifest.json").exists()
    assert len(list(remediation_dir.glob("*/remediate.sh"))) == 3


def test_cli_fail_on_high_returns_nonzero() -> None:
    result = runner.invoke(app, ["analyze", "--snapshot", str(FIXTURE), "--fail-on", "high"])
    assert result.exit_code == 1
