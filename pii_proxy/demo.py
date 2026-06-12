import json
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from pii_proxy.adapters.inbound.http import create_app
from pii_proxy.adapters.outbound.audit import AppendOnlyFile
from pii_proxy.adapters.outbound.detector import PatternDetector
from pii_proxy.adapters.outbound.inference import FixtureInference
from pii_proxy.application.infer import InferWithMasking


def main():
    with TemporaryDirectory() as state:
        path = Path(state) / "audit.jsonl"
        use_case = InferWithMasking(PatternDetector(), FixtureInference(), AppendOnlyFile(path))
        reader = "fixture-reader-secret"
        restorer = "fixture-restorer-secret"
        text = "Test card 4242 4242 4242 4242 and the same card 4242424242424242."

        with TestClient(create_app(use_case, reader, restorer)) as client:
            for token, restore in ((reader, False), (reader, True), (restorer, True)):
                response = client.post(
                    "/v1/infer",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"text": text, "restore": restore},
                )
                print(response.status_code, json.dumps(response.json()))
        print("Audit events")
        for line in path.read_text().splitlines():
            print(line)


if __name__ == "__main__":
    main()
