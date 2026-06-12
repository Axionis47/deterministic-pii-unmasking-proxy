import re

from pii_proxy.domain.redaction import Finding, PLACEHOLDER


FORMATTED_SSN = re.compile(r"(?<!\w)[0-9]{3}([ -])[0-9]{2}\1[0-9]{4}(?!\w)")
LABELED_SSN = re.compile(r"\bSSN\s*[:#]?\s*(?P<number>[0-9]{9})(?!\w)", re.IGNORECASE)
CARD_PATTERNS = (
    re.compile(r"(?<!\w)[0-9]{13,19}(?!\w)"),
    re.compile(r"(?<!\w)[0-9]{4}([ -])[0-9]{6}\1[0-9]{5}(?!\w)"),
    re.compile(r"(?<!\w)[0-9]{4}([ -])[0-9]{4}\1[0-9]{4}\1[0-9]{1,4}(?!\w)"),
    re.compile(r"(?<!\w)[0-9]{4}([ -])[0-9]{4}\1[0-9]{4}\1[0-9]{4}\1[0-9]{1,3}(?!\w)"),
)


def digits(value: str) -> str:
    return value.replace(" ", "").replace("-", "")


def passes_luhn(value: str) -> bool:
    total = sum(
        (2 * digit - 9 if digit > 4 else 2 * digit) if index % 2 else digit
        for index, digit in enumerate(map(int, reversed(value)))
    )
    return total % 10 == 0


class PatternDetector:
    def find(self, text: str) -> tuple[Finding, ...]:
        candidates = []
        for pattern in CARD_PATTERNS:
            for match in pattern.finditer(text):
                canonical = digits(match.group())
                if len(set(canonical)) > 1 and passes_luhn(canonical):
                    candidates.append(Finding(match.start(), match.end(), "pan", canonical))
        for match in FORMATTED_SSN.finditer(text):
            candidates.append(Finding(match.start(), match.end(), "ssn", digits(match.group())))
        for match in LABELED_SSN.finditer(text):
            start, end = match.span("number")
            candidates.append(Finding(start, end, "ssn", match.group("number")))

        markers = [match.span() for match in PLACEHOLDER.finditer(text)]
        findings = []
        for item in sorted(candidates, key=lambda item: (item.start, -item.end)):
            if findings and item.start < findings[-1].end:
                continue
            if any(item.start < end and start < item.end for start, end in markers):
                continue
            findings.append(item)
        return tuple(findings)
