from datetime import datetime, timedelta

import pytest

from pii_proxy.adapters.outbound.audit import ObjectLockAudit, event_bytes
from pii_proxy.application.infer import AuditEvent


def test_put_writes_single_compliance_locked_event(monkeypatch):
    boto3 = pytest.importorskip("boto3")
    stub = pytest.importorskip("botocore.stub")
    client = boto3.client("s3", region_name="us-east-1", aws_access_key_id="fixture", aws_secret_access_key="fixture")
    monkeypatch.setattr(boto3, "client", lambda _: client)
    event = AuditEvent("event-id", "request-id", "reader", "masked", "2026-11-25T12:00:00+00:00", 1)
    sink = ObjectLockAudit("fixture-bucket", retention_days=7)

    with stub.Stubber(client) as provider:
        provider.add_response(
            "put_object",
            {"VersionId": "fixture-version"},
            {
                "Bucket": "fixture-bucket",
                "Key": "audit/request-id/event-id.json",
                "Body": event_bytes(event),
                "ContentType": "application/json",
                "ChecksumAlgorithm": "SHA256",
                "IfNoneMatch": "*",
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": datetime.fromisoformat(event.occurred_at) + timedelta(days=7),
            },
        )
        sink.append(event)
        provider.assert_no_pending_responses()
