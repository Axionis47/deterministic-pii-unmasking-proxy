from dataclasses import dataclass
import hmac
import re
from typing import Callable
from uuid import UUID


PLACEHOLDER = re.compile(
    r"\[\[PII:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\]\]"
)


@dataclass(frozen=True)
class Finding:
    start: int
    end: int
    kind: str
    canonical: str


@dataclass(frozen=True)
class MaskedText:
    text: str
    originals: dict[str, str]


def replace_findings(
    text: str, findings: tuple[Finding, ...], replacement: Callable[[Finding], str]
) -> str:
    parts = []
    cursor = 0
    for finding in findings:
        parts.append(text[cursor:finding.start])
        parts.append(replacement(finding))
        cursor = finding.end
    parts.append(text[cursor:])
    return "".join(parts)


def mask_text(text: str, findings: tuple[Finding, ...], request_key: bytes) -> MaskedText:
    originals = {}

    def placeholder(finding: Finding) -> str:
        identity = f"{finding.kind}:{finding.canonical}".encode()
        digest = hmac.digest(request_key, identity, "sha256")
        token = f"[[PII:{UUID(bytes=digest[:16], version=4)}]]"
        originals.setdefault(token, text[finding.start:finding.end])
        return token

    return MaskedText(replace_findings(text, findings, placeholder), originals)


def remove_emitted_identifiers(text: str, findings: tuple[Finding, ...]) -> str:
    return replace_findings(text, findings, lambda _: "[REDACTED]")


def restore_known_placeholders(text: str, originals: dict[str, str]) -> tuple[str, int]:
    restored = 0

    def restore(match: re.Match[str]) -> str:
        nonlocal restored
        token = match.group()
        if token in originals:
            restored += 1
            return originals[token]
        return token

    return PLACEHOLDER.sub(restore, text), restored
