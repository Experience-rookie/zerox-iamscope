import json
from pathlib import Path

from zerox_iamscope.analyzer import analyze_snapshot
from zerox_iamscope.models import Severity

FIXTURE = Path(__file__).parent / "fixtures" / "sample_snapshot.json"


def test_snapshot_analysis_finds_high_risk_cloud_paths() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = analyze_snapshot(snapshot, profile="fixture")

    assert result.tool == "ZeroX IAMScope"
    assert result.version == "3.0.0"
    assert result.account_id == "123456789012"
    finding_ids = [finding.id for finding in result.findings]
    assert len(finding_ids) == len(set(finding_ids))
    assert {"CP-IAM-001", "CP-IAM-XACCT-001", "CP-IAM-PE-001", "CP-IAM-PE-003", "CP-DATA-001"}.issubset(set(finding_ids))
    assert any(finding.severity == Severity.CRITICAL for finding in result.findings)
    assert result.risk_score > 0
    assert any(edge.relation == "runs-as" for edge in result.edges)
    assert any(edge.relation == "can-assume" for edge in result.edges)


def test_findings_include_reviewable_remediation_plans() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = analyze_snapshot(snapshot)

    for finding in result.findings:
        assert finding.remediation_plan is not None
        assert finding.remediation_plan.warnings
    s3_finding = next(item for item in result.findings if item.id == "CP-DATA-001")
    assert "put-public-access-block" in s3_finding.remediation_plan.aws_cli[0]
    assert "aws_s3_bucket_public_access_block" in s3_finding.remediation_plan.terraform


def test_analysis_is_deterministic() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    first = analyze_snapshot(snapshot).model_dump_json()
    second = analyze_snapshot(snapshot).model_dump_json()
    assert first == second
