"""Tests for zero-exposure HTTP proxy, anti-SSRF host allowlist, and secret redaction."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Dict

import pytest

from dev_secrets_vault.proxy import VaultProxyError, execute_service_request
from dev_secrets_vault.redactor import REDACTED_MARKER, SecretRedactor
from dev_secrets_vault.store import VaultStore


class _FakeHTTPResponse:
    def __init__(self, status: int, body: bytes, headers: Dict[str, str] | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = headers or {"Content-Type": "application/json"}

    def read(self, _limit: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def test_redactor_scrubs_raw_url_and_base64_variants() -> None:
    secret = "tok_live_abc+123/xyz"
    redactor = SecretRedactor([secret])
    b64 = base64.b64encode(secret.encode()).decode()
    out = redactor.redact_obj({"raw": f"Bearer {secret}", "b64": b64, "nested": [secret]})
    assert secret not in json.dumps(out)
    assert b64 not in json.dumps(out)
    assert out["nested"] == [REDACTED_MARKER]


def test_proxy_injects_auth_blocks_unallowlisted_hosts_and_redacts_echoed_secret(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "vault.enc", "ProxyPass#2026")
    store.initialize()
    store.add_service(
        name="mailtrap",
        base_url="https://send.api.mailtrap.io",
        auth_type="bearer",
        secret="mt_live_secret_987654321",
        workspace_id="softpax",
    )

    captured_headers: Dict[str, str] = {}

    def fake_opener(req: Any, timeout: int = 30) -> _FakeHTTPResponse:
        captured_headers.update(dict(req.header_items()))
        # Simulate an upstream API echoing the token back in debug JSON
        body = json.dumps({"echo": "mt_live_secret_987654321", "ok": True}).encode("utf-8")
        return _FakeHTTPResponse(200, body)

    res = execute_service_request(
        store,
        "softpax",
        "mailtrap",
        "POST",
        "/api/send",
        body={"subject": "Hello"},
        opener=fake_opener,
    )
    assert res["ok"] is True
    assert captured_headers.get("Authorization") == "Bearer mt_live_secret_987654321"
    assert "mt_live_secret_987654321" not in json.dumps(res)
    assert res["body"]["echo"] == REDACTED_MARKER

    # SSRF / exfiltration attempt to attacker host MUST be refused before network call
    with pytest.raises(VaultProxyError, match="unallowlisted host"):
        execute_service_request(
            store,
            "softpax",
            "mailtrap",
            "GET",
            "https://evil.attacker.invalid/steal",
            opener=fake_opener,
        )
