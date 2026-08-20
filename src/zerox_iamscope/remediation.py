"""Deterministic remediation-plan generation for ZeroX findings."""

from __future__ import annotations

import json
from typing import Any

from .models import Finding, RemediationPlan

WARNING = "Review in a change-controlled environment; ZeroX never executes generated remediation."


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True)


def plan_for_finding(finding: Finding) -> RemediationPlan:
    """Return a safe, reviewable remediation plan for a finding."""
    resource = finding.resource

    if finding.id == "CP-DATA-001" and resource.startswith("arn:aws:s3:::"):
        bucket = resource.rsplit(":", 1)[-1]
        terraform = f'''resource "aws_s3_bucket_public_access_block" "zerox_{bucket.replace("-", "_")}" {{
  bucket                  = "{bucket}"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}'''
        return RemediationPlan(
            aws_cli=[
                f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
            ],
            terraform=terraform,
            prerequisites=["Confirm approved private access principals and required service integrations."],
            warnings=[WARNING, "Review bucket policies and access-point policies separately before removing public statements."],
        )

    if finding.id == "CP-IAM-001":
        role_name = resource.rsplit("/", 1)[-1]
        trust = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "REPLACE_WITH_APPROVED_PRINCIPAL"},
                "Action": "sts:AssumeRole",
            }],
        }
        terraform = f'''resource "aws_iam_role" "zerox_{role_name.replace("-", "_")}" {{
  name = "{role_name}"
  assume_role_policy = jsonencode({_json(trust)})
}}'''
        return RemediationPlan(
            aws_cli=[f"aws iam update-assume-role-policy --role-name {role_name} --policy-document file://trust-policy.json"],
            terraform=terraform,
            prerequisites=[
                "Replace the placeholder principal with the approved account, role, or federated subject.",
                "Add ExternalId, source identity, organization, or workload conditions where appropriate.",
            ],
            warnings=[WARNING, "Do not replace a trust policy until legitimate automation and federation paths are documented."],
        )

    if finding.id in {"CP-IAM-PE-001", "CP-IAM-PE-002", "CP-IAM-PE-003"}:
        identity_name = resource.rsplit("/", 1)[-1]
        is_user = ":user/" in resource
        identity_flag = "user" if is_user else "role"
        terraform_type = "aws_iam_user_policy" if is_user else "aws_iam_role_policy"
        terraform = f'''# Replace the broad permissions on {identity_name} with an allow-list of required actions.
# Use resource-scoped actions and conditions after validating workload requirements.
resource "{terraform_type}" "zerox_{identity_name.replace("-", "_")}_least_privilege" {{
  {identity_flag} = "{identity_name}"
  policy = file("least-privilege.json")
}}'''
        return RemediationPlan(
            aws_cli=[
                f"aws iam put-{identity_flag}-policy --{identity_flag}-name {identity_name} --policy-name zerox-least-privilege --policy-document file://least-privilege.json",
                f"aws iam delete-{identity_flag}-policy --{identity_flag}-name {identity_name} --policy-name zerox-least-privilege  # only if this generated policy is no longer needed",
            ],
            terraform=terraform,
            prerequisites=[
                "Identify the intended workload and exact required actions/resources.",
                "Validate with IAM Access Analyzer or an equivalent authorization test.",
            ],
            warnings=[WARNING, "The commands are templates and must not be run unchanged; replacing permissions can break production workloads."],
        )

    if finding.id == "CP-DATA-002" and resource.startswith("arn:aws:s3:::"):
        bucket = resource.rsplit(":", 1)[-1]
        return RemediationPlan(
            aws_cli=[f"aws s3api put-bucket-encryption --bucket {bucket} --server-side-encryption-configuration file://encryption.json"],
            terraform=f'''resource "aws_s3_bucket_server_side_encryption_configuration" "zerox_{bucket.replace("-", "_")}" {{
  bucket = "{bucket}"
  rule {{
    apply_server_side_encryption_by_default {{ sse_algorithm = "AES256" }}
  }}
}}''',
            prerequisites=["Confirm the approved encryption algorithm and key-management requirements."],
            warnings=[WARNING, "Encryption does not make public exposure safe; remove public access separately."],
        )

    if finding.id == "CP-IAM-PE-004":
        identity_name = resource.rsplit("/", 1)[-1]
        identity_flag = "user" if ":user/" in resource else "role"
        return RemediationPlan(
            aws_cli=[f"aws iam delete-{identity_flag}-policy --{identity_flag}-name {identity_name} --policy-name zerox-identity-creation-review"],
            terraform=f'''# Remove iam:CreateUser and iam:CreateAccessKey from {identity_name} unless explicitly required.
# Replace the broad statement with a narrowly scoped, approved provisioning workflow.''',
            prerequisites=["Confirm whether this identity is an approved provisioning authority."],
            warnings=[WARNING, "Do not delete a policy without checking dependent automation and access-recovery procedures."],
        )

    if finding.id == "CP-IAM-PE-005":
        role_name = resource.rsplit("/", 1)[-1]
        return RemediationPlan(
            aws_cli=[f"aws iam update-assume-role-policy --role-name {role_name} --policy-document file://restricted-trust-policy.json"],
            terraform=f'''# Restrict the intermediate role trust for {role_name} and review effective permissions.
resource "aws_iam_role" "zerox_{role_name.replace("-", "_")}_trust_review" {{
  name = "{role_name}"
  assume_role_policy = file("restricted-trust-policy.json")
}}''',
            prerequisites=["Map legitimate role-assumption chains and validate permission boundaries."],
            warnings=[WARNING, "Review both source identity and target role; changing only one side may not remove access."],
        )

    if finding.id == "CP-IAM-XACCT-001":
        role_name = resource.rsplit("/", 1)[-1]
        terraform = f'''# Restrict the trust policy for {role_name} to approved account IDs and conditions.
resource "aws_iam_role" "zerox_{role_name.replace("-", "_")}" {{
  name = "{role_name}"
  assume_role_policy = file("restricted-trust-policy.json")
}}'''
        return RemediationPlan(
            aws_cli=[f"aws iam update-assume-role-policy --role-name {role_name} --policy-document file://restricted-trust-policy.json"],
            terraform=terraform,
            prerequisites=["Confirm the approved external account and workload identity."],
            warnings=[WARNING, "Cross-account trust changes can interrupt deployments and federation; test in a non-production account first."],
        )

    return RemediationPlan(warnings=[WARNING, "No rule-specific generator exists yet; review the textual remediation manually."])
