from dataclasses import dataclass
from datetime import datetime, timezone
from secrets import token_bytes
from typing import Protocol
from uuid import uuid4

from pii_proxy.domain.redaction import (
    Finding,
    mask_text,
    remove_emitted_identifiers,
    restore_known_placeholders,
)


class RestorationDenied(Exception):
    """The actor does not hold the restore capability."""


class InferenceUnavailable(Exception):
    """The provider failed without returning usable text."""


class AuditUnavailable(Exception):
    """The audit sink could not persist an event."""


@dataclass(frozen=True)
class Actor:
    id: str
    can_restore: bool


@dataclass(frozen=True)
class AuditEvent:
    id: str
    request_id: str
    actor: str
    action: str
    occurred_at: str
    count: int


@dataclass(frozen=True)
class InferenceResult:
    request_id: str
    text: str


class Detector(Protocol):
    def find(self, text: str) -> tuple[Finding, ...]: ...


class Inference(Protocol):
    def generate(self, text: str) -> str: ...


class AuditSink(Protocol):
    def append(self, event: AuditEvent) -> None: ...


@dataclass(frozen=True)
class InferWithMasking:
    detector: Detector
    inference: Inference
    audit: AuditSink

    def run(self, actor: Actor, text: str, restore: bool) -> InferenceResult:
        request_id = str(uuid4())

        def record(action: str, count: int = 0) -> None:
            self.audit.append(AuditEvent(
                str(uuid4()), request_id, actor.id, action, datetime.now(timezone.utc).isoformat(), count
            ))

        if restore and not actor.can_restore:
            record("restoration_denied")
            raise RestorationDenied

        findings = self.detector.find(text)
        masked = mask_text(text, findings, token_bytes(32))
        record("masked", len(findings))
        try:
            generated = self.inference.generate(masked.text)
        except InferenceUnavailable:
            record("inference_failed")
            raise

        emitted = self.detector.find(generated)
        safe_output = remove_emitted_identifiers(generated, emitted)
        if emitted:
            record("model_output_redacted", len(emitted))
        if restore:
            safe_output, count = restore_known_placeholders(safe_output, masked.originals)
            record("restored", count)
        else:
            record("returned_masked")
        return InferenceResult(request_id, safe_output)
