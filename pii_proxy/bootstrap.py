import os
from pathlib import Path

from pii_proxy.adapters.inbound.http import create_app
from pii_proxy.adapters.outbound.audit import AppendOnlyFile, ObjectLockAudit
from pii_proxy.adapters.outbound.detector import PatternDetector
from pii_proxy.adapters.outbound.inference import FixtureInference, HttpInference
from pii_proxy.application.infer import InferWithMasking


def build_app():
    reader = os.environ["PII_READER_TOKEN"]
    restorer = os.environ["PII_RESTORER_TOKEN"]
    if min(len(reader), len(restorer)) < 16 or reader == restorer:
        raise ValueError("Configure two distinct bearer credentials of at least 16 characters.")

    provider_url = os.environ.get("PII_INFERENCE_URL")
    if provider_url:
        inference = HttpInference(provider_url, os.environ.get("PII_INFERENCE_TOKEN"))
    else:
        inference = FixtureInference()

    bucket = os.environ.get("PII_AUDIT_BUCKET")
    if bucket:
        retention = int(os.environ["PII_AUDIT_RETENTION_DAYS"])
        if retention < 1:
            raise ValueError("Audit retention must be at least one day.")
        audit = ObjectLockAudit(bucket, retention)
    else:
        path = Path(os.environ.get("PII_AUDIT_PATH", ".state/audit.jsonl"))
        path.parent.mkdir(parents=True, exist_ok=True)
        audit = AppendOnlyFile(path)

    return create_app(InferWithMasking(PatternDetector(), inference, audit), reader, restorer)
