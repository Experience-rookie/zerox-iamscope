from __future__ import annotations

import json
import tempfile
from pathlib import Path

from typer.testing import CliRunner

from zerox_iamscope.analyzer import analyze_snapshot
from zerox_iamscope.cli import app
from zerox_iamscope.reporting import compare_results, to_sarif

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
runner = CliRunner()


def run_case(name: str, snapshot: dict, expected: set[str], forbidden: set[str] | None = None) -> dict:
    result = analyze_snapshot(snapshot, profile="validation")
    actual = {item.id for item in result.findings}
    return {
        "name": name,
        "expected_rules": sorted(expected),
        "forbidden_rules": sorted(forbidden or set()),
        "actual_rules": sorted(actual),
        "missing": sorted(expected - actual),
        "unexpected": sorted(actual & (forbidden or set())),
        "finding_count": len(result.findings),
        "risk_score": result.risk_score,
        "unique_ids": len(actual) == len(result.findings),
        "passed": expected <= actual and not (actual & (forbidden or set())) and len(actual) == len(result.findings),
    }


def base() -> dict:
    return {"schema_version": "1.0", "account_id": "123456789012", "region": "us-east-1", "principals": [], "resources": [], "workloads": []}


def principal(arn: str, actions: list[str], trust: dict | None = None, resource: str = "*") -> dict:
    return {
        "arn": arn,
        "type": "role",
        "trust": trust or {},
        "permissions": [],
        "policies": [{"Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}}],
    }


def main() -> None:
    cases: list[dict] = []

    wildcard_policy = base()
    wildcard_policy["principals"] = [principal("arn:aws:iam::123456789012:role/PolicyAdmin", ["iam:AttachRolePolicy"])]
    cases.append(run_case("broad policy mutation", wildcard_policy, {"CP-IAM-PE-003"}))

    lambda_chain = base()
    lambda_chain["principals"] = [principal("arn:aws:iam::123456789012:role/LambdaBuilder", ["iam:PassRole", "lambda:CreateFunction"])]
    cases.append(run_case("PassRole plus Lambda", lambda_chain, {"CP-IAM-PE-001"}))

    ec2_chain = base()
    ec2_chain["principals"] = [principal("arn:aws:iam::123456789012:role/EC2Builder", ["iam:PassRole", "ec2:RunInstances"])]
    cases.append(run_case("PassRole plus EC2", ec2_chain, {"CP-IAM-PE-002"}))

    persistence = base()
    persistence["principals"] = [principal("arn:aws:iam::123456789012:user/Provisioner", ["iam:CreateUser", "iam:CreateAccessKey"])]
    cases.append(run_case("identity creation persistence", persistence, {"CP-IAM-PE-004"}))

    wildcard_trust = base()
    wildcard_trust["principals"] = [principal("arn:aws:iam::123456789012:role/WildTrust", [], {"Principal": {"AWS": "*"}})]
    cases.append(run_case("wildcard trust", wildcard_trust, {"CP-IAM-001"}))

    external_trust = base()
    external_trust["principals"] = [principal("arn:aws:iam::123456789012:role/ExternalTrust", [], {"Principal": {"AWS": "arn:aws:iam::999999999999:root"}})]
    cases.append(run_case("unconditioned external trust", external_trust, {"CP-IAM-XACCT-001"}))

    public_sensitive = base()
    public_sensitive["resources"] = [{"arn": "arn:aws:s3:::sensitive", "service": "s3", "public": True, "sensitive": True}]
    cases.append(run_case("public sensitive resource", public_sensitive, {"CP-DATA-001"}))

    public_unencrypted = base()
    public_unencrypted["resources"] = [{"arn": "arn:aws:s3:::public", "service": "s3", "public": True, "sensitive": False, "encrypted": False}]
    cases.append(run_case("public unencrypted resource", public_unencrypted, {"CP-DATA-002"}))

    safe_trust = base()
    safe_trust["principals"] = [principal("arn:aws:iam::123456789012:role/Scoped", [], {"Principal": {"AWS": "arn:aws:iam::999999999999:role/Trusted"}, "Condition": {"StringEquals": {"sts:ExternalId": "approved"}}})]
    cases.append(run_case("conditioned external trust negative control", safe_trust, set(), {"CP-IAM-XACCT-001"}))

    safe_policy = base()
    safe_policy["principals"] = [principal("arn:aws:iam::123456789012:role/Scoped", ["s3:GetObject"], resource="arn:aws:s3:::approved/*")]
    cases.append(run_case("scoped least privilege negative control", safe_policy, set(), {"CP-IAM-PE-003", "CP-IAM-PE-001", "CP-IAM-PE-002", "CP-IAM-PE-004"}))

    empty = analyze_snapshot(base())
    cases.append({"name": "empty snapshot", "passed": not empty.findings, "finding_count": len(empty.findings), "risk_score": empty.risk_score})

    sample = json.loads((FIXTURES / "sample_snapshot.json").read_text())
    advanced = json.loads((FIXTURES / "advanced_snapshot.json").read_text())
    current = analyze_snapshot(advanced)
    baseline_payload = current.model_dump()
    baseline_payload["findings"] = baseline_payload["findings"][:-1]
    baseline = current.model_validate({**current.model_dump(), "findings": baseline_payload["findings"]})
    diff = compare_results(current, baseline)
    sarif = to_sarif(current)

    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        sarif_path = temp_path / "findings.sarif"
        cli_sarif = runner.invoke(app, ["analyze", "--snapshot", str(FIXTURES / "advanced_snapshot.json"), "--format", "sarif", "--output", str(sarif_path)])
        remediation = runner.invoke(app, ["remediate", "--snapshot", str(FIXTURES / "advanced_snapshot.json"), "--output-dir", str(temp_path / "remediation")])
        fail_on = runner.invoke(app, ["analyze", "--snapshot", str(FIXTURES / "advanced_snapshot.json"), "--fail-on", "high"])
        collect_without_consent = runner.invoke(app, ["collect", "--output", str(temp_path / "snapshot.json")])
        malformed = temp_path / "bad.json"
        malformed.write_text("{not-json")
        malformed_result = runner.invoke(app, ["analyze", "--snapshot", str(malformed)])
        safety_files = list((temp_path / "remediation").rglob("*")) if (temp_path / "remediation").exists() else []
        safety_text = "\n".join(path.read_text(errors="ignore") for path in safety_files if path.is_file())
        integration = {
            "sarif_exit": cli_sarif.exit_code,
            "sarif_version": sarif_path.exists() and json.loads(sarif_path.read_text())["version"],
            "remediation_exit": remediation.exit_code,
            "remediation_scripts": len(list((temp_path / "remediation").glob("*/remediate.sh"))),
            "remediation_terraform": len(list((temp_path / "remediation").glob("*/remediation.tf"))),
            "secret_retrieval_absent": "get-secret-value" not in safety_text and "get-parameter" not in safety_text,
            "fail_on_high_exit": fail_on.exit_code,
            "collect_without_consent_nonzero": collect_without_consent.exit_code != 0,
            "malformed_input_nonzero": malformed_result.exit_code != 0,
        }

    payload = {
        "tool": "ZeroX IAMScope",
        "version": "3.0.0",
        "purpose": "Validate intended daily cloud-security workflow and reduce false positives through negative controls.",
        "cases": cases,
        "cross_function": {
            "deterministic": analyze_snapshot(sample).model_dump_json() == analyze_snapshot(sample).model_dump_json(),
            "advanced_finding_count": len(current.findings),
            "advanced_unique_ids": len({item.id for item in current.findings}) == len(current.findings),
            "baseline_new": len(diff["new"]),
            "baseline_resolved": len(diff["resolved"]),
            "sarif_results": len(sarif["runs"][0]["results"]),
        },
        "integration": integration,
    }
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


if __name__ == "__main__":
    main()
