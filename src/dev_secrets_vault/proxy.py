"""Zero-exposure HTTP API proxy with anti-SSRF host allowlist enforcement."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional

from dev_secrets_vault.redactor import SecretRedactor
from dev_secrets_vault.store import VaultStore

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
DEFAULT_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 128 * 1024


class VaultProxyError(Exception):
    """Raised when an outbound request violates host allowlist or protocol safety rules."""


def build_target_url(base_url: str, path: str, allowed_hosts: list[str], query: Optional[Dict[str, Any]] = None) -> str:
    """Resolve and validate the target URL strictly against allowed_hosts."""
    raw_path = str(path or "/").strip()
    if raw_path.startswith(("http://", "https://")):
        target = raw_path
    else:
        rel = raw_path if raw_path.startswith("/") else f"/{raw_path}"
        target = f"{base_url.rstrip('/')}{rel}"

    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise VaultProxyError(f"Blocked invalid URL scheme or host: '{target}'")
    if parsed.username or parsed.password:
        raise VaultProxyError("URL userinfo credentials are forbidden.")

    host = parsed.hostname.lower()
    allowed = {h.lower() for h in allowed_hosts}
    if host not in allowed:
        raise VaultProxyError(
            f"Blocked outbound request to unallowlisted host '{host}'. Allowed hosts: {sorted(allowed)}"
        )

    if query:
        existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for k, v in query.items():
            existing.append((str(k), str(v)))
        target = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(existing)))
    return target


def execute_service_request(
    store: VaultStore,
    workspace_id: str,
    service: str,
    method: str,
    path: str = "/",
    *,
    headers: Optional[Dict[str, str]] = None,
    query: Optional[Dict[str, Any]] = None,
    body: Any = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    opener: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute an authenticated HTTP request in memory and return a secret-redacted response."""
    http_method = str(method or "GET").upper()
    if http_method not in ALLOWED_METHODS:
        raise VaultProxyError(f"Unsupported HTTP method '{method}'.")

    scope, entry = store.resolve_service_internal(workspace_id, service)
    secret = str(entry.get("secret") or "")
    auth_type = str(entry.get("auth_type") or "bearer")
    allowed_hosts = list(entry.get("allowed_hosts") or [])

    req_query = dict(query or {})
    req_headers: Dict[str, str] = {
        str(k): str(v)
        for k, v in (headers or {}).items()
        if str(k).lower() not in ("authorization", "host")
    }

    if auth_type == "bearer":
        req_headers["Authorization"] = f"Bearer {secret}"
    elif auth_type == "header":
        hdr_name = str(entry.get("header_name") or "X-API-Key")
        req_headers[hdr_name] = secret
    elif auth_type == "basic":
        user = str(entry.get("username") or "")
        token = base64.b64encode(f"{user}:{secret}".encode("utf-8")).decode("ascii")
        req_headers["Authorization"] = f"Basic {token}"
    elif auth_type == "query":
        param_name = str(entry.get("query_param") or "api_key")
        req_query[param_name] = secret

    target_url = build_target_url(str(entry["base_url"]), path, allowed_hosts, req_query)

    payload_bytes: Optional[bytes] = None
    if body is not None:
        if isinstance(body, (dict, list)):
            payload_bytes = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            payload_bytes = body.encode("utf-8")
        else:
            payload_bytes = str(body).encode("utf-8")

    req = urllib.request.Request(target_url, data=payload_bytes, headers=req_headers, method=http_method)
    redactor = SecretRedactor(store.all_workspace_secret_values(workspace_id))
    http_open = opener or urllib.request.urlopen

    status_code = 0
    resp_headers: Dict[str, str] = {}
    raw_body = b""
    try:
        with http_open(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", 200))
            resp_headers = dict(resp.headers.items()) if getattr(resp, "headers", None) else {}
            raw_body = resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as err:
        status_code = int(err.code)
        resp_headers = dict(err.headers.items()) if err.headers else {}
        raw_body = err.read(MAX_RESPONSE_BYTES)

    text_body = raw_body.decode("utf-8", errors="replace")
    try:
        parsed_body: Any = redactor.redact_obj(json.loads(text_body))
    except json.JSONDecodeError:
        parsed_body = redactor.redact_text(text_body)

    safe_headers = redactor.redact_obj(
        {k: v for k, v in resp_headers.items() if k.lower() not in ("set-cookie", "authorization")}
    )

    return {
        "ok": 200 <= status_code < 400,
        "scope": scope,
        "service": service,
        "status_code": status_code,
        "headers": safe_headers,
        "body": parsed_body,
    }
