from dataclasses import dataclass

import httpx

from pii_proxy.application.infer import InferenceUnavailable


class FixtureInference:
    def generate(self, text: str) -> str:
        return f"Processed: {text}"


@dataclass(frozen=True)
class HttpInference:
    url: str
    token: str | None

    def generate(self, text: str) -> str:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else None
        try:
            response = httpx.post(self.url, json={"text": text}, headers=headers, timeout=10)
            response.raise_for_status()
            content = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise InferenceUnavailable from exc
        if not isinstance(content, dict) or not isinstance(content.get("text"), str):
            raise InferenceUnavailable
        return content["text"]
