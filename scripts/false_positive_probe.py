from __future__ import annotations

import json

from zerox_iamscope.analyzer import analyze_snapshot


def base():
    return {"schema_version": "1.0", "account_id": "123456789012", "region": "us-east-1", "principals": [], "resources": [], "workloads": []}


def main():
    cases = {}

    explicit_deny = base()
    explicit_deny["principals"] = [{
        "arn": "arn:aws:iam::123456789012:role/Denied",
        "type": "role",
        "trust": {},
        "permissions": [],
        "policies": [{"Document": {"Statement": [{"Effect": "Deny", "Action": ["iam:PassRole", "lambda:CreateFunction", "iam:AttachRolePolicy"], "Resource": "*"}]}}],
    }]
    deny_result = analyze_snapshot(explicit_deny)
    cases["explicit_deny_only"] = [{"id": item.id, "severity": item.severity.value} for item in deny_result.findings]

    constrained_chain = base()
    constrained_chain["principals"] = [{
        "arn": "arn:aws:iam::123456789012:role/ConstrainedBuilder",
        "type": "role",
        "trust": {},
        "permissions": [],
        "policies": [{"Document": {"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "arn:aws:iam::123456789012:role/ApprovedLambdaRole", "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}]}}],
    }]
    constrained_result = analyze_snapshot(constrained_chain)
    cases["constrained_passrole_lambda"] = [{"id": item.id, "severity": item.severity.value, "confidence": item.confidence, "priority_score": item.priority_score} for item in constrained_result.findings]

    service_trust = base()
    service_trust["principals"] = [{
        "arn": "arn:aws:iam::123456789012:role/LambdaExecution",
        "type": "role",
        "trust": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
        "permissions": [],
        "policies": [],
    }]
    service_result = analyze_snapshot(service_trust)
    cases["service_principal_trust"] = [{"id": item.id, "severity": item.severity.value} for item in service_result.findings]

    print(json.dumps(cases, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
