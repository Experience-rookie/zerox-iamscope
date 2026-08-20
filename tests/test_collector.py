from typing import Any

from zerox_iamscope import collector


class EmptyPaginator:
    def paginate(self, **kwargs: Any):
        return [{}]


class FakeIAM:
    def get_paginator(self, name: str) -> EmptyPaginator:
        return EmptyPaginator()


class FakeSTS:
    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": "123456789012"}


class FakeOrganizations:
    def describe_organization(self) -> dict[str, Any]:
        return {"Organization": {"Id": "o-example"}}


class FakeS3:
    def list_buckets(self) -> dict[str, list[Any]]:
        return {"Buckets": []}


class FakeLambda:
    def get_paginator(self, name: str) -> EmptyPaginator:
        return EmptyPaginator()


class FakeSession:
    region_name = "us-east-1"

    def __init__(self, **kwargs: Any) -> None:
        self.clients = {
            "iam": FakeIAM(),
            "sts": FakeSTS(),
            "organizations": FakeOrganizations(),
            "s3": FakeS3(),
            "lambda": FakeLambda(),
        }

    def client(self, name: str) -> Any:
        return self.clients[name]


def test_collector_emits_complete_integrity_checked_snapshot(monkeypatch) -> None:
    monkeypatch.setattr(collector.boto3, "Session", FakeSession)
    snapshot = collector.collect_aws_snapshot(profile="test", region="us-east-1")

    assert snapshot["collector"]["read_only"] is True
    assert snapshot["collector"]["secret_values_collected"] is False
    assert snapshot["collection"]["complete"] is True
    assert snapshot["collection"]["warnings"] == []
    assert snapshot["collection"]["apis"]["iam.list_roles"] == "ok"
    assert snapshot["integrity"]["algorithm"] == "sha256"
    assert len(snapshot["integrity"]["sha256"]) == 64
