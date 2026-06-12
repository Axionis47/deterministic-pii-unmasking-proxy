from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
import json
import os
from pathlib import Path

from pii_proxy.application.infer import AuditEvent, AuditUnavailable


def event_bytes(event: AuditEvent) -> bytes:
    return (json.dumps(asdict(event), separators=(",", ":")) + "\n").encode()


@dataclass(frozen=True)
class AppendOnlyFile:
    path: Path

    def append(self, event: AuditEvent) -> None:
        line = event_bytes(event)
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                if os.write(descriptor, line) != len(line):
                    raise AuditUnavailable
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise AuditUnavailable from exc


class ObjectLockAudit:
    def __init__(self, bucket: str, retention_days: int):
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError

        self.client = boto3.client("s3")
        self.errors = (BotoCoreError, ClientError)
        self.bucket = bucket
        self.retention = timedelta(days=retention_days)

    def append(self, event: AuditEvent) -> None:
        retain_until = datetime.fromisoformat(event.occurred_at) + self.retention
        try:
            self.client.put_object(
                Bucket=self.bucket,
                Key=f"audit/{event.request_id}/{event.id}.json",
                Body=event_bytes(event),
                ContentType="application/json",
                ChecksumAlgorithm="SHA256",
                IfNoneMatch="*",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
            )
        except self.errors as exc:
            raise AuditUnavailable from exc
