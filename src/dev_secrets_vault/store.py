"""Per-workspace isolated secret namespace store."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from dev_secrets_vault.crypto import atomic_write_encrypted, decrypt_payload, encrypt_payload

DEFAULT_VAULT_PATH = Path.home() / ".dev-secrets-vault" / "vault.enc"
BINDING_FILENAME = ".dev-vault.json"
VALID_AUTH_TYPES = frozenset({"bearer", "header", "basic", "query"})
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class VaultStoreError(Exception):
    """Raised on invalid workspace names, missing entries, or isolation violations."""


def default_vault_path() -> Path:
    raw = os.environ.get("DEV_VAULT_PATH", "").strip()
    if raw:
        return Path(os.path.expanduser(raw)).resolve()
    return DEFAULT_VAULT_PATH


def normalize_workspace_id(workspace_id: str) -> str:
    clean = str(workspace_id or "").strip().lower()
    clean = re.sub(r"[^a-z0-9._-]+", "-", clean).strip("-")
    if not clean or clean == "global" or not _SLUG_RE.match(clean):
        raise VaultStoreError(
            f"Invalid workspace identifier '{workspace_id}'. Use lowercase alphanumeric, '.', '_', or '-'."
        )
    return clean


def resolve_workspace_id(workspace_path: Optional[str] = None, explicit_workspace: Optional[str] = None) -> str:
    """Resolve the active workspace namespace from explicit ID, .dev-vault.json, or directory basename."""
    if explicit_workspace:
        return normalize_workspace_id(explicit_workspace)

    base = Path(workspace_path or os.getcwd()).expanduser().resolve()
    for candidate in (base, *base.parents):
        pointer = candidate / BINDING_FILENAME
        if pointer.is_file():
            try:
                meta = json.loads(pointer.read_text(encoding="utf-8"))
                if isinstance(meta, dict) and meta.get("workspace"):
                    return normalize_workspace_id(str(meta["workspace"]))
            except (OSError, json.JSONDecodeError) as exc:
                raise VaultStoreError(f"Invalid {BINDING_FILENAME} at {pointer}: {exc}") from exc
    return normalize_workspace_id(base.name)


def write_workspace_binding(workspace_dir: Path, workspace_id: str) -> Path:
    """Write a safe-to-commit .dev-vault.json pointer file (contains workspace ID only, zero secrets)."""
    ws_id = normalize_workspace_id(workspace_id)
    target = workspace_dir.expanduser().resolve() / BINDING_FILENAME
    target.write_text(json.dumps({"workspace": ws_id}, indent=2) + "\n", encoding="utf-8")
    return target


def _empty_vault() -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "workspaces": {},
        "global": {"services": {}, "env": {}},
    }


def _extract_host(base_url: str) -> str:
    parsed = urlparse(str(base_url or "").strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise VaultStoreError(f"Service base_url must be a valid http(s) URL: '{base_url}'")
    return parsed.hostname.lower()


class VaultStore:
    """Encrypted, per-workspace isolated vault manager."""

    def __init__(self, vault_path: Path, passphrase: str) -> None:
        self.vault_path = Path(vault_path).expanduser().resolve()
        self._passphrase = passphrase

    def initialize(self, *, overwrite: bool = False) -> Path:
        if self.vault_path.exists() and not overwrite:
            raise VaultStoreError(f"Vault already exists at {self.vault_path}. Pass overwrite=True to replace.")
        self._save(_empty_vault())
        return self.vault_path

    def _load(self) -> Dict[str, Any]:
        if not self.vault_path.is_file():
            raise VaultStoreError(
                f"Vault file not found at {self.vault_path}. Run 'dev-vault init' in your terminal first."
            )
        data = decrypt_payload(self.vault_path.read_bytes(), self._passphrase)
        data.setdefault("schema_version", 1)
        data.setdefault("workspaces", {})
        data.setdefault("global", {"services": {}, "env": {}})
        data["global"].setdefault("services", {})
        data["global"].setdefault("env", {})
        return data

    def _save(self, data: Dict[str, Any]) -> None:
        blob = encrypt_payload(data, self._passphrase)
        atomic_write_encrypted(self.vault_path, blob)

    def _bucket(self, data: Dict[str, Any], workspace_id: Optional[str], *, is_global: bool = False) -> Dict[str, Any]:
        if is_global:
            return data["global"]
        ws = normalize_workspace_id(workspace_id or "")
        return data["workspaces"].setdefault(ws, {"services": {}, "env": {}})

    # -- Mutations (CLI only; never exposed to MCP) -------------------------

    def add_service(
        self,
        *,
        name: str,
        base_url: str,
        auth_type: str,
        secret: str,
        workspace_id: Optional[str] = None,
        is_global: bool = False,
        header_name: Optional[str] = None,
        query_param: Optional[str] = None,
        username: Optional[str] = None,
        allowed_hosts: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        svc_name = str(name or "").strip().lower()
        if not _SLUG_RE.match(svc_name):
            raise VaultStoreError(f"Invalid service name '{name}'.")
        if auth_type not in VALID_AUTH_TYPES:
            raise VaultStoreError(f"Unsupported auth_type '{auth_type}'. Choose from: {sorted(VALID_AUTH_TYPES)}")
        if not secret:
            raise VaultStoreError("Service secret value must not be empty.")

        primary_host = _extract_host(base_url)
        hosts = sorted({primary_host, *(h.strip().lower() for h in (allowed_hosts or []) if h.strip())})

        data = self._load()
        bucket = self._bucket(data, workspace_id, is_global=is_global)
        entry: Dict[str, Any] = {
            "base_url": base_url.rstrip("/"),
            "auth_type": auth_type,
            "secret": secret,
            "allowed_hosts": hosts,
        }
        if header_name:
            entry["header_name"] = header_name
        if query_param:
            entry["query_param"] = query_param
        if username:
            entry["username"] = username

        bucket["services"][svc_name] = entry
        self._save(data)
        return self._public_service_meta(svc_name, entry, scope="global" if is_global else normalize_workspace_id(workspace_id or ""))

    def set_env(
        self,
        *,
        key: str,
        value: str,
        workspace_id: Optional[str] = None,
        is_global: bool = False,
    ) -> str:
        clean_key = str(key or "").strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", clean_key):
            raise VaultStoreError(f"Invalid environment variable name '{key}'.")
        data = self._load()
        bucket = self._bucket(data, workspace_id, is_global=is_global)
        bucket["env"][clean_key] = str(value)
        self._save(data)
        return clean_key

    # -- Safe Metadata Reads (MCP-exposed; zero secrets) --------------------

    @staticmethod
    def _public_service_meta(name: str, entry: Dict[str, Any], *, scope: str) -> Dict[str, Any]:
        return {
            "name": name,
            "scope": scope,
            "base_url": entry.get("base_url", ""),
            "auth_type": entry.get("auth_type", "bearer"),
            "allowed_hosts": list(entry.get("allowed_hosts") or []),
        }

    def list_services(self, workspace_id: str, *, include_global: bool = True) -> List[Dict[str, Any]]:
        ws = normalize_workspace_id(workspace_id)
        data = self._load()
        result: List[Dict[str, Any]] = []
        ws_services = (data["workspaces"].get(ws) or {}).get("services") or {}
        for svc_name, entry in sorted(ws_services.items()):
            result.append(self._public_service_meta(svc_name, entry, scope=ws))
        if include_global:
            for svc_name, entry in sorted((data["global"].get("services") or {}).items()):
                if svc_name not in ws_services:
                    result.append(self._public_service_meta(svc_name, entry, scope="global"))
        return result

    def list_env_keys(self, workspace_id: str, *, include_global: bool = True) -> List[Dict[str, str]]:
        ws = normalize_workspace_id(workspace_id)
        data = self._load()
        ws_env = (data["workspaces"].get(ws) or {}).get("env") or {}
        rows = [{"key": k, "scope": ws} for k in sorted(ws_env.keys())]
        if include_global:
            for k in sorted((data["global"].get("env") or {}).keys()):
                if k not in ws_env:
                    rows.append({"key": k, "scope": "global"})
        return rows

    # -- Internal Resolution (in-memory only; never returned directly) ------

    def resolve_service_internal(self, workspace_id: str, service_name: str) -> Tuple[str, Dict[str, Any]]:
        """Resolve a service strictly inside the given workspace (falling back to opt-in global only)."""
        ws = normalize_workspace_id(workspace_id)
        svc = str(service_name or "").strip().lower()
        data = self._load()
        ws_services = (data["workspaces"].get(ws) or {}).get("services") or {}
        if svc in ws_services:
            return ws, dict(ws_services[svc])
        global_services = (data["global"].get("services") or {})
        if svc in global_services:
            return "global", dict(global_services[svc])
        raise VaultStoreError(
            f"Service '{svc}' is not configured in workspace '{ws}' (or global scope)."
        )

    def resolve_env_internal(
        self,
        workspace_id: str,
        keys: Optional[List[str]] = None,
        *,
        include_global: bool = True,
    ) -> Dict[str, str]:
        """Resolve decrypted env vars strictly for this workspace (plus opt-in global)."""
        ws = normalize_workspace_id(workspace_id)
        data = self._load()
        merged: Dict[str, str] = {}
        if include_global:
            merged.update({str(k): str(v) for k, v in ((data["global"].get("env") or {}).items())})
        ws_env = (data["workspaces"].get(ws) or {}).get("env") or {}
        merged.update({str(k): str(v) for k, v in ws_env.items()})
        if keys is not None:
            return {k: merged[k] for k in keys if k in merged}
        return merged

    def all_workspace_secret_values(self, workspace_id: str) -> List[str]:
        """Collect all secret values accessible to this workspace for output redaction."""
        ws = normalize_workspace_id(workspace_id)
        data = self._load()
        values: List[str] = []
        for bucket in (data["global"], data["workspaces"].get(ws) or {}):
            for entry in (bucket.get("services") or {}).values():
                sec = str(entry.get("secret") or "")
                if sec:
                    values.append(sec)
            for val in (bucket.get("env") or {}).values():
                sval = str(val or "")
                if sval:
                    values.append(sval)
        return values
