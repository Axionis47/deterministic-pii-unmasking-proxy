from dataclasses import dataclass, field
import json

from fastapi.testclient import TestClient
import pytest

from pii_proxy.adapters.inbound.http import create_app
from pii_proxy.adapters.outbound.audit import AppendOnlyFile
from pii_proxy.adapters.outbound.detector import PatternDetector
from pii_proxy.application.infer import AuditUnavailable, InferenceUnavailable, InferWithMasking
from pii_proxy.domain.redaction import PLACEHOLDER


READER_TOKEN = "test-reader-fixture"
RESTORER_TOKEN = "test-restorer-fixture"
READER = {"Authorization": f"Bearer {READER_TOKEN}"}
RESTORER = {"Authorization": f"Bearer {RESTORER_TOKEN}"}
PAN = "4242 4242 4242 4242"
PAN_DIGITS = "4242424242424242"
SSN = "900-12-1234"
UNKNOWN = "[[PII:ea6d5ab0-c5de-4c04-ae10-65dd97f5acba]]"


@dataclass
class RecordingModel:
    seen: list[str] = field(default_factory=list)
    output: str | None = None

    def generate(self, text: str) -> str:
        self.seen.append(text)
        return text if self.output is None else self.output


@pytest.fixture
def system(tmp_path):
    path = tmp_path / "audit.jsonl"
    model = RecordingModel()
    use_case = InferWithMasking(PatternDetector(), model, AppendOnlyFile(path))
    with TestClient(create_app(use_case, READER_TOKEN, RESTORER_TOKEN)) as client:
        yield client, model, path


def request(client, content, headers=READER, restore=False):
    return client.post("/v1/infer", headers=headers, json={"text": content, "restore": restore})


def test_formatted_variants_share_only_the_current_request_mapping(system):
    client, model, _ = system
    text = f"Card {PAN}, card {PAN_DIGITS}, SSN {SSN}, and SSN 900121234. Order 876543210."
    first = request(client, text)
    assert first.status_code == 200
    assert first.headers["Cache-Control"] == "no-store"
    placeholders = PLACEHOLDER.findall(model.seen[0])
    assert len(placeholders) == 4
    assert placeholders[0] == placeholders[1]
    assert placeholders[2] == placeholders[3]
    assert placeholders[0] != placeholders[2]
    assert "876543210" in model.seen[0]
    assert PAN not in model.seen[0]
    assert PAN_DIGITS not in model.seen[0]
    assert SSN not in model.seen[0]

    model.output = placeholders[0]
    second = request(client, text, RESTORER, restore=True)
    assert second.status_code == 200
    assert second.json()["text"] == placeholders[0]
    assert placeholders[0] not in model.seen[1]


def test_authorized_restoration_returns_only_known_exact_placeholders(system):
    _, model, path = system

    class Model:
        def generate(self, text: str) -> str:
            model.seen.append(text)
            exact = PLACEHOLDER.search(text).group()
            return f"{exact} {exact.replace('PII', 'pii', 1)} {UNKNOWN} {SSN}"

    use_case = InferWithMasking(PatternDetector(), Model(), AppendOnlyFile(path))
    with TestClient(create_app(use_case, READER_TOKEN, RESTORER_TOKEN)) as client:
        result = request(client, f"Card {PAN}", RESTORER, restore=True)
    assert result.status_code == 200
    assert PAN not in model.seen[0]
    assert result.json()["text"].startswith(f"{PAN} [[pii:")
    assert result.json()["text"].endswith(f"{UNKNOWN} [REDACTED]")
    assert SSN not in result.json()["text"]


def test_mask_only_and_restore_denial_do_not_disclose_values(system):
    client, model, path = system
    denied = request(client, PAN, restore=True)
    assert denied.status_code == 403
    assert not model.seen

    response = request(client, PAN, headers={"Authorization": "Bearer invalid"})
    assert response.status_code == 401
    assert not model.seen

    model.output = f"The model emitted {PAN} and {SSN}."
    response = request(client, f"Card {PAN}")
    assert response.status_code == 200
    assert response.json()["text"] == "The model emitted [REDACTED] and [REDACTED]."

    audit = path.read_text()
    assert all(secret not in audit for secret in (PAN, PAN_DIGITS, SSN, "test-reader-fixture"))
    events = [json.loads(line) for line in audit.splitlines()]
    assert [event["action"] for event in events] == [
        "restoration_denied", "masked", "model_output_redacted", "returned_masked"
    ]
    assert {event["actor"] for event in events} == {"reader"}


def test_validation_and_provider_errors_have_safe_responses(system):
    client, _, path = system
    invalid = client.post("/v1/infer", headers=READER, json={"unexpected": SSN})
    assert invalid.status_code == 422
    assert SSN not in invalid.text

    class BadModel:
        def generate(self, text: str) -> str:
            raise InferenceUnavailable(SSN)

    use_case = InferWithMasking(PatternDetector(), BadModel(), AppendOnlyFile(path))
    with TestClient(create_app(use_case, READER_TOKEN, RESTORER_TOKEN)) as client:
        failed = request(client, PAN)
    assert failed.status_code == 502
    assert SSN not in failed.text
    assert "inference_failed" in path.read_text()


def test_audit_failure_blocks_model_and_output(system):
    _, model, _ = system

    class BrokenAudit:
        def append(self, event):
            raise AuditUnavailable

    use_case = InferWithMasking(PatternDetector(), model, BrokenAudit())
    with TestClient(create_app(use_case, READER_TOKEN, RESTORER_TOKEN)) as client:
        response = request(client, PAN, RESTORER, restore=True)
    assert response.status_code == 503
    assert not model.seen


def test_detects_standard_groupings_without_masking_a_luhn_failure():
    text = f"Visa {PAN} 123, Amex 3782-822463-10005, invalid 4242424242424241."
    findings = PatternDetector().find(text)
    assert [text[item.start:item.end] for item in findings] == [PAN, "3782-822463-10005"]
