import time

from zerox_iamscope.analyzer import analyze_snapshot


def test_analyzer_handles_large_snapshot_within_local_budget() -> None:
    principals = [{
        "arn": f"arn:aws:iam::123456789012:role/Worker{i}",
        "type": "role",
        "trust": {},
        "permissions": [],
        "policies": [{"Document": {"Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::approved-{i}/*",
        }]}}],
    } for i in range(500)]
    snapshot = {
        "schema_version": "1.0",
        "account_id": "123456789012",
        "region": "us-east-1",
        "principals": principals,
        "resources": [],
        "workloads": [],
    }

    started = time.perf_counter()
    result = analyze_snapshot(snapshot)
    elapsed = time.perf_counter() - started

    assert not result.findings
    assert len(result.nodes) == 500
    assert elapsed < 2.0
