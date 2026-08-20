"""Read-only AWS snapshot collection for authorized assessments."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

SCHEMA_VERSION = "1.0"


def _json_safe(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


def _policy_document(iam: Any, arn: str, version_id: str | None) -> dict[str, Any] | None:
    if not version_id:
        return None
    try:
        response = iam.get_policy_version(PolicyArn=arn, VersionId=version_id)
        return response.get("PolicyVersion", {}).get("Document")
    except ClientError:
        return None


def _attached_policies(iam: Any, kind: str, identity_name: str) -> list[dict[str, Any]]:
    paginator = iam.get_paginator(f"list_attached_{kind}_policies")
    policies: list[dict[str, Any]] = []
    for page in paginator.paginate(**{f"{kind.title()}Name": identity_name}):
        for policy in page.get("AttachedPolicies", []):
            policy_copy = dict(policy)
            arn = policy.get("PolicyArn", "")
            try:
                metadata = iam.get_policy(PolicyArn=arn).get("Policy", {})
            except ClientError:
                metadata = {}
            policy_copy["DefaultVersionId"] = metadata.get("DefaultVersionId")
            policy_copy["Document"] = _policy_document(iam, arn, metadata.get("DefaultVersionId"))
            policies.append(_json_safe(policy_copy))
    return policies


def _inline_policies(iam: Any, kind: str, identity_name: str) -> list[dict[str, Any]]:
    list_method = f"list_{kind}_policies"
    get_method = f"get_{kind}_policy"
    paginator = iam.get_paginator(list_method)
    policies: list[dict[str, Any]] = []
    for page in paginator.paginate(**{f"{kind.title()}Name": identity_name}):
        for policy_name in page.get("PolicyNames", []):
            try:
                response = getattr(iam, get_method)(**{f"{kind.title()}Name": identity_name, "PolicyName": policy_name})
                policies.append({"PolicyName": policy_name, "Document": _json_safe(response.get("PolicyDocument", {}))})
            except ClientError:
                policies.append({"PolicyName": policy_name, "Document": None})
    return policies


def _identity_record(iam: Any, identity: dict[str, Any], kind: str) -> dict[str, Any]:
    name_key = "RoleName" if kind == "role" else "UserName"
    name = identity.get(name_key, "unknown")
    record: dict[str, Any] = {
        "arn": identity.get("Arn"),
        "type": kind,
        "permissions": [],
        "policies": [],
        "path": identity.get("Path"),
        "created": _json_safe(identity.get("CreateDate")),
        "tags": {},
    }
    if kind == "role":
        record["trust"] = _json_safe(identity.get("AssumeRolePolicyDocument", {}))
        record["permissions_boundary"] = _json_safe(identity.get("PermissionsBoundary"))
    else:
        record["trust"] = {}
        record["permissions_boundary"] = _json_safe(identity.get("PermissionsBoundary"))
    record["policies"].extend(_attached_policies(iam, kind, name))
    record["policies"].extend(_inline_policies(iam, kind, name))
    return record


def collect_aws_snapshot(profile: str | None = None, region: str | None = None) -> dict[str, Any]:
    """Collect a versioned, deliberately read-only AWS assessment snapshot.

    This collector never retrieves secret values and never performs mutations.
    The caller is responsible for written authorization and scope confirmation.
    """
    session = boto3.Session(profile_name=profile, region_name=region)
    iam = session.client("iam")
    sts = session.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    effective_region = session.region_name or region or "global"
    snapshot: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "account_id": account_id,
        "region": effective_region,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "collector": {"provider": "aws", "read_only": True, "secret_values_collected": False},
        "principals": [],
        "resources": [],
        "workloads": [],
        "organization": {},
        "collection": {"complete": True, "apis": {}, "warnings": []},
    }

    try:
        role_paginator = iam.get_paginator("list_roles")
        for page in role_paginator.paginate():
            for role in page.get("Roles", []):
                snapshot["principals"].append(_identity_record(iam, role, "role"))
        snapshot["collection"]["apis"]["iam.list_roles"] = "ok"
    except (BotoCoreError, ClientError) as exc:
        snapshot["collection"]["apis"]["iam.list_roles"] = "unavailable"
        snapshot["collection"]["warnings"].append(f"iam.list_roles unavailable: {type(exc).__name__}")

    try:
        user_paginator = iam.get_paginator("list_users")
        for page in user_paginator.paginate():
            for user in page.get("Users", []):
                snapshot["principals"].append(_identity_record(iam, user, "user"))
        snapshot["collection"]["apis"]["iam.list_users"] = "ok"
    except (BotoCoreError, ClientError) as exc:
        snapshot["collection"]["apis"]["iam.list_users"] = "unavailable"
        snapshot["collection"]["warnings"].append(f"iam.list_users unavailable: {type(exc).__name__}")

    try:
        org = session.client("organizations")
        snapshot["organization"] = _json_safe(org.describe_organization().get("Organization", {}))
    except (BotoCoreError, ClientError) as exc:
        snapshot["organization"] = {"status": "unavailable-or-not-authorized"}
        snapshot["collection"]["apis"]["organizations.describe_organization"] = "unavailable"
        snapshot["collection"]["warnings"].append(f"organizations.describe_organization unavailable: {type(exc).__name__}")
    else:
        snapshot["collection"]["apis"]["organizations.describe_organization"] = "ok"

    s3 = session.client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (BotoCoreError, ClientError) as exc:
        buckets = []
        snapshot["collection"]["apis"]["s3.list_buckets"] = "unavailable"
        snapshot["collection"]["warnings"].append(f"s3.list_buckets unavailable: {type(exc).__name__}")
    else:
        snapshot["collection"]["apis"]["s3.list_buckets"] = "ok"
    for bucket in buckets:
        name = bucket.get("Name")
        if not name:
            continue
        resource: dict[str, Any] = {
            "arn": f"arn:aws:s3:::{name}",
            "service": "s3",
            "public": False,
            "sensitive": False,
            "encrypted": False,
            "tags": {},
        }
        try:
            resource["public"] = bool(s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic", False))
        except ClientError:
            try:
                status = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
                resource["public"] = not all(status.get(key, False) for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
            except ClientError:
                resource["public"] = "unknown"
        try:
            s3.get_bucket_encryption(Bucket=name)
            resource["encrypted"] = True
        except ClientError:
            resource["encrypted"] = False
        snapshot["resources"].append(resource)

    try:
        lam = session.client("lambda")
        for page in lam.get_paginator("list_functions").paginate():
            for function in page.get("Functions", []):
                snapshot["workloads"].append({
                    "arn": function.get("FunctionArn"),
                    "service": "lambda",
                    "role": function.get("Role"),
                    "runtime": function.get("Runtime"),
                    "public": False,
                })
        snapshot["collection"]["apis"]["lambda.list_functions"] = "ok"
    except (BotoCoreError, ClientError) as exc:
        snapshot["workloads"].append({"service": "lambda", "status": "unavailable-or-not-authorized"})
        snapshot["collection"]["apis"]["lambda.list_functions"] = "unavailable"
        snapshot["collection"]["warnings"].append(f"lambda.list_functions unavailable: {type(exc).__name__}")

    snapshot["collection"]["complete"] = not snapshot["collection"]["warnings"]
    canonical = json.dumps(_json_safe(snapshot), sort_keys=True, separators=(",", ":")).encode()
    snapshot["integrity"] = {"algorithm": "sha256", "sha256": hashlib.sha256(canonical).hexdigest()}
    return _json_safe(snapshot)
