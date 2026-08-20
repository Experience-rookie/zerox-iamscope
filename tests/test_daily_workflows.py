import json
from pathlib import Path

from zerox_iamscope.analyzer import analyze_snapshot
from zerox_iamscope.reporting import compare_results, to_sarif

FIXTURE = Path(__file__).parent / "fixtures" / "advanced_snapshot.json"


def test_advanced_snapshot_detects_multihop_and_workload_paths() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = analyze_snapshot(snapshot)
    finding_ids = {item.id for item in result.findings}

    assert "CP-IAM-PE-002" in finding_ids
    assert "CP-IAM-PE-005" in finding_ids
    assert "CP-DATA-002" in finding_ids
    assert any(edge.relation == "runs-as" and "lambda" in edge.target for edge in result.edges)
    assert result.metadata["schema_version"] == "1.0"
    assert all(item.priority_score > 0 for item in result.findings)
    assert any(item.priority_score >= 5.0 for item in result.findings)


def test_sarif_output_has_rules_and_results() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = analyze_snapshot(snapshot)
    sarif = to_sarif(result)

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ZeroX IAMScope"
    assert run["results"]
    assert run["tool"]["driver"]["rules"]
    assert "priority_score" in run["results"][0]["properties"] or "severity" in run["results"][0]["properties"]


def test_baseline_diff_identifies_new_and_resolved_findings() -> None:
    snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
    current = analyze_snapshot(snapshot)
    baseline_payload = current.model_dump()
    baseline_payload["findings"] = baseline_payload["findings"][:-1]
    baseline = analyze_snapshot({"account_id": snapshot["account_id"], "region": snapshot["region"]})
    baseline = baseline.model_validate({**baseline.model_dump(), "findings": baseline_payload["findings"]})

    diff = compare_results(current, baseline)
    assert len(diff["new"]) == 1
    assert not diff["resolved"]
    assert diff["new"][0].id == current.findings[-1].id


def test_constrained_passrole_is_medium_advisory_not_high_alert() -> None:
    snapshot = {
        "schema_version": "1.0",
        "account_id": "123456789012",
        "region": "us-east-1",
        "principals": [{
            "arn": "arn:aws:iam::123456789012:role/ConstrainedBuilder",
            "type": "role",
            "trust": {},
            "permissions": [],
            "policies": [{"Document": {"Statement": [{
                "Effect": "Allow",
                "Action": ["iam:PassRole", "lambda:CreateFunction"],
                "Resource": "arn:aws:iam::123456789012:role/ApprovedLambdaRole",
                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
            }]}}],
        }],
        "resources": [],
        "workloads": [],
    }
    result = analyze_snapshot(snapshot)
    finding = next(item for item in result.findings if item.id == "CP-IAM-PE-001")
    assert finding.severity.value == "medium"
    assert finding.confidence < 0.7
    assert finding.priority_score < 5.0


def test_explicit_deny_blocks_escalation_finding() -> None:
    snapshot = {
        "schema_version": "1.0",
        "account_id": "123456789012",
        "region": "us-east-1",
        "principals": [{
            "arn": "arn:aws:iam::123456789012:role/DeniedBuilder",
            "type": "role",
            "trust": {},
            "permissions": [],
            "policies": [{"Document": {"Statement": [
                {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"},
            ]}}],
        }],
        "resources": [],
        "workloads": [],
    }
    result = analyze_snapshot(snapshot)
    assert not {item.id for item in result.findings} & {"CP-IAM-PE-001", "CP-IAM-PE-002"}


def test_snapshot_integrity_status_is_visible() -> None:
    snapshot = {"schema_version": "1.0", "account_id": "123456789012", "region": "us-east-1", "principals": [], "resources": [], "workloads": []}
    result = analyze_snapshot(snapshot)
    assert result.metadata["integrity"]["status"] == "not-provided"
    snapshot["integrity"] = {"algorithm": "sha256", "sha256": "tampered"}
    result = analyze_snapshot(snapshot)
    assert result.metadata["integrity"]["status"] == "mismatch"
