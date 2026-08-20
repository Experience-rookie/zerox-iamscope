"""Offline ZeroX IAMScope cloud-security rules for AWS snapshots."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .models import AnalysisResult, Evidence, Finding, GraphEdge, GraphNode, NodeType, Severity
from .remediation import plan_for_finding

ZEROX_CLOUD_REFERENCE = "https://owasp.org/www-project-cloud-security/"
AWS_IAM_REFERENCE = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html"
_ACCOUNT_RE = re.compile(r"^\d{12}$")


def _node_for_principal(principal: dict[str, Any], account_id: str | None) -> GraphNode:
    arn = principal.get("arn", "unknown-principal")
    label = arn.rsplit("/", 1)[-1]
    node_type = NodeType.ROLE if principal.get("type") == "role" else NodeType.PRINCIPAL
    return GraphNode(id=arn, type=node_type, label=label, account_id=account_id)


def _trust_entries(trust: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    statements = trust.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if statements:
        entries: list[tuple[str, dict[str, Any]]] = []
        for statement in statements:
            for principal in _principal_values(statement):
                entries.append((principal, statement.get("Condition", {})))
        return entries
    return [(principal, trust.get("Condition", {})) for principal in _principal_values(trust)]


def _principal_values(policy: dict[str, Any]) -> list[str]:
    value = policy.get("Principal", {}).get("AWS", [])
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


def _policy_statements(principal: dict[str, Any]) -> list[dict[str, Any]]:
    statements: list[dict[str, Any]] = []
    for policy in principal.get("policies", []):
        document = policy.get("Document", policy)
        if not isinstance(document, dict):
            continue
        if "Statement" not in document and ("Action" in document or "Effect" in document):
            statements.append(document)
            continue
        items = document.get("Statement", [])
        if isinstance(items, dict):
            items = [items]
        statements.extend(item for item in items if isinstance(item, dict))
    return statements


def _actions(principal: dict[str, Any]) -> set[str]:
    actions = {str(item) for item in principal.get("permissions", [])}
    for statement in _policy_statements(principal):
        if statement.get("Effect", "Allow") != "Allow":
            continue
        statement_actions = statement.get("Action", [])
        if isinstance(statement_actions, str):
            statement_actions = [statement_actions]
        actions.update(str(item) for item in statement_actions)
    return actions


def _denied_actions(principal: dict[str, Any]) -> set[str]:
    denied: set[str] = set()
    for statement in _policy_statements(principal):
        if statement.get("Effect") != "Deny":
            continue
        statement_actions = statement.get("Action", [])
        if isinstance(statement_actions, str):
            statement_actions = [statement_actions]
        denied.update(str(item) for item in statement_actions)
    return denied


def _effective_actions(principal: dict[str, Any]) -> set[str]:
    allowed = _actions(principal)
    denied = _denied_actions(principal)
    return {action for action in allowed if action not in denied and not any(
        pattern.endswith(":*") and action.startswith(pattern[:-1]) for pattern in denied
    ) and "*" not in denied}


def _has_action(actions: set[str], action: str) -> bool:
    return action in actions or "*" in actions or f"{action.split(':', 1)[0]}:*" in actions


def _has_wildcard_resource(principal: dict[str, Any]) -> bool:
    for statement in _policy_statements(principal):
        resource = statement.get("Resource")
        if resource == "*" or resource == ["*"] or isinstance(resource, list) and "*" in resource:
            return True
    return False


def _action_is_tightly_scoped(principal: dict[str, Any], action: str) -> bool:
    for statement in _policy_statements(principal):
        if statement.get("Effect", "Allow") != "Allow":
            continue
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if action not in actions and "*" not in actions and f"{action.split(':', 1)[0]}:*" not in actions:
            continue
        resource = statement.get("Resource")
        has_condition = bool(statement.get("Condition"))
        resource_is_wildcard = resource == "*" or resource == ["*"] or isinstance(resource, list) and "*" in resource
        if not resource_is_wildcard and has_condition:
            return True
    return False


def _integrity_status(snapshot: dict[str, Any]) -> dict[str, str]:
    integrity = snapshot.get("integrity")
    if not isinstance(integrity, dict) or not integrity.get("sha256"):
        return {"status": "not-provided"}
    payload = dict(snapshot)
    payload.pop("integrity", None)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    observed = hashlib.sha256(canonical).hexdigest()
    expected = str(integrity.get("sha256"))
    return {"status": "verified" if observed == expected else "mismatch", "expected": expected, "observed": observed}


def _add_finding(findings: list[Finding], finding: Finding) -> None:
    tags = set(finding.tags)
    if "public-exposure" in tags:
        finding.exposure = 1.0
    elif "cross-account" in tags:
        finding.exposure = 0.85
    if "privilege-escalation" in tags or "attack-path" in tags:
        finding.exploitability = 0.9
        finding.blast_radius = 0.9
    elif finding.severity == Severity.CRITICAL:
        finding.blast_radius = 0.85
    finding.refresh_priority_score()
    finding.remediation_plan = plan_for_finding(finding)
    findings.append(finding)


def _escalation_rules(principal: dict[str, Any], account_id: str | None) -> list[Finding]:
    arn = principal.get("arn", "unknown-principal")
    actions = _effective_actions(principal)
    wildcard_resource = _has_wildcard_resource(principal)
    findings: list[Finding] = []

    if wildcard_resource and any(_has_action(actions, item) for item in ("iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutRolePolicy")):
        _add_finding(findings, Finding(
            id="CP-IAM-PE-003", title="Principal can attach or replace IAM policies broadly", severity=Severity.CRITICAL,
            category="privilege-escalation", summary="The principal can modify IAM policies with wildcard resource scope.",
            impact="A compromised principal may grant itself or another identity administrator-level permissions.",
            remediation="Replace wildcard IAM policy-management permissions with narrowly scoped actions and resources.", confidence=0.97, resource=arn,
            evidence=[Evidence(source="iam.identity-policy", statement="Policy-management action has wildcard resource scope", data={"actions": sorted(actions), "account_id": account_id})],
            references=[AWS_IAM_REFERENCE], tags=["iam", "privilege-escalation", "policy-mutation"],
        ))
    if _has_action(actions, "iam:PassRole") and _has_action(actions, "lambda:CreateFunction"):
        constrained = _action_is_tightly_scoped(principal, "iam:PassRole")
        _add_finding(findings, Finding(
            id="CP-IAM-PE-001", title="PassRole plus Lambda function creation may enable privilege escalation", severity=Severity.MEDIUM if constrained else Severity.HIGH,
            category="privilege-escalation", summary="The principal can pass an IAM role to a newly created Lambda function.",
            impact="If the role is more privileged and Lambda execution is reachable, the principal may obtain the role’s effective permissions.",
            remediation="Restrict iam:PassRole to approved role ARNs and constrain Lambda creation to approved functions, code paths, and conditions.", confidence=0.62 if constrained else 0.91, resource=arn,
            evidence=[Evidence(source="iam.permission-chain", statement="iam:PassRole + lambda:CreateFunction", data={"actions": sorted(actions)})],
            references=[AWS_IAM_REFERENCE], tags=["iam", "privilege-escalation", "lambda", "passrole"],
        ))
    if _has_action(actions, "iam:PassRole") and _has_action(actions, "ec2:RunInstances"):
        constrained = _action_is_tightly_scoped(principal, "iam:PassRole")
        _add_finding(findings, Finding(
            id="CP-IAM-PE-002", title="PassRole plus EC2 launch permissions may enable privilege escalation", severity=Severity.MEDIUM if constrained else Severity.HIGH,
            category="privilege-escalation", summary="The principal can pass an IAM role while launching EC2 instances.",
            impact="A compromised principal may launch compute with a more privileged instance profile and access its permissions.",
            remediation="Scope iam:PassRole to approved instance profiles and constrain ec2:RunInstances by image, subnet, security group, and resource tags.", confidence=0.60 if constrained else 0.90, resource=arn,
            evidence=[Evidence(source="iam.permission-chain", statement="iam:PassRole + ec2:RunInstances", data={"actions": sorted(actions)})],
            references=[AWS_IAM_REFERENCE], tags=["iam", "privilege-escalation", "ec2", "passrole"],
        ))
    if _has_action(actions, "iam:CreateAccessKey") and _has_action(actions, "iam:CreateUser"):
        _add_finding(findings, Finding(
            id="CP-IAM-PE-004", title="Principal can create users and access keys", severity=Severity.HIGH,
            category="privilege-escalation", summary="The principal can create an identity and provision credentials for it.",
            impact="A compromised principal may establish durable access outside the intended workload identity lifecycle.",
            remediation="Remove identity-creation permissions from workload identities or require tightly scoped conditions and approval controls.", confidence=0.88, resource=arn,
            evidence=[Evidence(source="iam.permission-chain", statement="iam:CreateUser + iam:CreateAccessKey", data={"actions": sorted(actions)})],
            references=[AWS_IAM_REFERENCE], tags=["iam", "privilege-escalation", "persistence"],
        ))
    return findings


def _external_account(value: str) -> str | None:
    if _ACCOUNT_RE.match(value):
        return value
    if value.startswith("arn:aws:iam::"):
        parts = value.split(":")
        if len(parts) > 4 and _ACCOUNT_RE.match(parts[4]):
            return parts[4]
    return None


def analyze_snapshot(snapshot: dict[str, Any], profile: str | None = None) -> AnalysisResult:
    """Analyze a versioned, sanitized snapshot without making network calls."""
    account_id = snapshot.get("account_id")
    region = snapshot.get("region")
    findings: list[Finding] = []
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    principal_map = {item.get("arn"): item for item in snapshot.get("principals", []) if item.get("arn")}

    for principal in snapshot.get("principals", []):
        arn = principal.get("arn", "unknown-principal")
        nodes.append(_node_for_principal(principal, account_id))
        trust = principal.get("trust", {})
        trusted_entries = _trust_entries(trust)
        trusted_principals = [item[0] for item in trusted_entries]
        if "*" in trusted_principals:
            _add_finding(findings, Finding(
                id="CP-IAM-001", title="Role can be assumed by any AWS principal", severity=Severity.HIGH,
                category="identity-trust", summary="The role trust policy contains a wildcard AWS principal.",
                impact="An external or unintended principal may assume the role if no compensating condition blocks access.",
                remediation="Restrict the trust policy to named principals or tightly scoped conditions, then retest cross-account access.", confidence=0.96, resource=arn,
                evidence=[Evidence(source="iam.trust-policy", statement="AWS Principal is wildcard", data={"principal": "*", "role": arn})],
                references=[AWS_IAM_REFERENCE], tags=["iam", "trust-policy", "cross-account"],
            ))
        for trusted, conditions in trusted_entries:
            trusted_account = _external_account(trusted)
            if trusted_account and trusted_account != account_id:
                edges.append(GraphEdge(source=trusted, target=arn, relation="can-assume", permission="sts:AssumeRole", conditions=conditions))
                if not conditions:
                    _add_finding(findings, Finding(
                        id="CP-IAM-XACCT-001", title="Role trusts an external AWS account without conditions", severity=Severity.HIGH,
                        category="cross-account-trust", summary="The role can be assumed from another account and has no visible trust conditions.",
                        impact="A compromise or misconfiguration in the external account may become a path into this account.",
                        remediation="Restrict the trust to the exact principal and add appropriate ExternalId, source identity, organization, or workload conditions.", confidence=0.93, resource=arn,
                        evidence=[Evidence(source="iam.trust-policy", statement="External account trust has no conditions", data={"trusted_account": trusted_account, "role": arn})],
                        references=[AWS_IAM_REFERENCE], tags=["iam", "cross-account", "trust-policy"],
                    ))
            elif trusted in principal_map:
                edges.append(GraphEdge(source=trusted, target=arn, relation="can-assume", permission="sts:AssumeRole", conditions=conditions))
                if _has_action(_effective_actions(principal_map[trusted]), "sts:AssumeRole") and _escalation_rules(principal, account_id):
                    _add_finding(findings, Finding(
                        id="CP-IAM-PE-005", title="Multi-hop role assumption reaches a privileged role", severity=Severity.HIGH,
                        category="attack-path", summary="A principal can assume an intermediate role that has a detected escalation path.",
                        impact="Chained role assumptions can bypass a seemingly low-privilege starting identity and expand the effective blast radius.",
                        remediation="Restrict the intermediate trust relationship and review the target role’s effective permissions and boundaries.", confidence=0.84, resource=arn,
                        evidence=[Evidence(source="iam.attack-path", statement="Principal-to-role-to-privileged-role chain", data={"source": trusted, "target": arn})],
                        references=[AWS_IAM_REFERENCE], tags=["iam", "attack-path", "multi-hop"],
                    ))
        findings.extend(_escalation_rules(principal, account_id))
        for permission in sorted(_effective_actions(principal)):
            if permission in {"iam:PassRole", "sts:AssumeRole", "lambda:CreateFunction", "ec2:RunInstances", "iam:CreateUser", "iam:CreateAccessKey"}:
                nodes.append(GraphNode(id=permission, type=NodeType.SERVICE, label=permission))
                edges.append(GraphEdge(source=arn, target=permission, relation="can-use", permission=permission))

    for resource in snapshot.get("resources", []):
        arn = resource.get("arn", "unknown-resource")
        service = str(resource.get("service", "unknown"))
        nodes.append(GraphNode(id=arn, type=NodeType.RESOURCE, label=arn.rsplit(":", 1)[-1], account_id=account_id, region=region, tags={"service": service}))
        if resource.get("public") and resource.get("sensitive"):
            _add_finding(findings, Finding(
                id="CP-DATA-001", title="Sensitive cloud resource is publicly exposed", severity=Severity.CRITICAL,
                category="data-exposure", summary="A resource marked sensitive is reachable through a public exposure setting.",
                impact="Unauthorised internet users may access sensitive data or metadata, creating confidentiality and regulatory risk.",
                remediation="Remove public access, restrict the resource policy to approved principals, and validate access from an unauthenticated test context.", confidence=0.99, resource=arn,
                evidence=[Evidence(source=f"{service}.resource-policy", statement="Resource is public and classified sensitive", data={"service": service, "policy": resource.get("policy", {})})],
                references=[ZEROX_CLOUD_REFERENCE], tags=["public-exposure", "sensitive-data", service],
            ))
        if resource.get("public") and resource.get("encrypted") is False:
            _add_finding(findings, Finding(
                id="CP-DATA-002", title="Public resource is not encrypted", severity=Severity.HIGH,
                category="data-protection", summary="A publicly reachable resource is marked as unencrypted.",
                impact="If exposed data is accessed, it lacks an encryption-at-rest control that may be required by policy or regulation.",
                remediation="Enable service-native encryption and remove public access unless it is explicitly required and approved.", confidence=0.86, resource=arn,
                evidence=[Evidence(source=f"{service}.encryption", statement="Public resource has encrypted=false", data={"service": service})],
                references=[ZEROX_CLOUD_REFERENCE], tags=["encryption", "public-exposure", service],
            ))
        if resource.get("role"):
            edges.append(GraphEdge(source=resource["role"], target=arn, relation="runs-as"))

    for workload in snapshot.get("workloads", []):
        arn = workload.get("arn")
        if not arn:
            continue
        nodes.append(GraphNode(id=arn, type=NodeType.RESOURCE, label=arn.rsplit(":", 1)[-1], account_id=account_id, region=region, tags={"service": str(workload.get("service", "workload"))}))
        if workload.get("role"):
            edges.append(GraphEdge(source=workload["role"], target=arn, relation="runs-as"))

    return AnalysisResult(
        profile=profile, account_id=account_id, region=region, findings=findings, nodes=nodes, edges=edges,
        metadata={
            "mode": "offline-snapshot",
            "safe_mode": True,
            "schema_version": snapshot.get("schema_version", "legacy"),
            "rules_engine": "zerox-iamscope-v3",
            "collection": snapshot.get("collection", {"complete": True, "apis": {}, "warnings": []}),
            "integrity": _integrity_status(snapshot),
            "context_quality": "complete" if snapshot.get("collection", {}).get("complete", True) else "partial",
        },
    )
