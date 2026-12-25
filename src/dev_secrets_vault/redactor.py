"""Recursive secret redaction to prevent accidental credential leakage to LLMs."""

from __future__ import annotations

import base64
from typing import Any, Iterable, List
from urllib.parse import quote

REDACTED_MARKER = "[REDACTED_SECRET]"
MIN_SECRET_LENGTH = 4


class SecretRedactor:
    """Scrub raw, URL-encoded, and Base64-encoded secret values from strings and structures."""

    def __init__(self, secrets: Iterable[str]) -> None:
        patterns: List[str] = []
        for raw in secrets:
            val = str(raw or "")
            if len(val) < MIN_SECRET_LENGTH:
                continue
            patterns.append(val)
            encoded_url = quote(val, safe="")
            if encoded_url != val:
                patterns.append(encoded_url)
            encoded_b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
            if encoded_b64 != val:
                patterns.append(encoded_b64)
        # Longest first prevents partial substring redaction leaks
        self._patterns = sorted(set(patterns), key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text or not self._patterns:
            return text
        out = text
        for pat in self._patterns:
            if pat in out:
                out = out.replace(pat, REDACTED_MARKER)
        return out

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, dict):
            return {self.redact_text(str(k)): self.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.redact_obj(item) for item in obj]
        return obj
