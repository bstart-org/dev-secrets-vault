"""Pure-Python Stdio JSON-RPC 2.0 MCP Server for Dev Secrets Vault."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from dev_secrets_vault import __version__
from dev_secrets_vault.proxy import execute_service_request
from dev_secrets_vault.redactor import SecretRedactor
from dev_secrets_vault.store import (
    VaultStore,
    VaultStoreError,
    default_vault_path,
    resolve_workspace_id,
)

PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "vault_list_services",
        "description": "List dev API services configured for the active workspace (names, auth types, allowed hosts — zero secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string", "description": "Absolute path to the active workspace root."},
                "include_global": {"type": "boolean", "default": True},
            },
            "required": ["workspace_path"],
        },
    },
    {
        "name": "vault_list_env_keys",
        "description": "List environment variable names stored for the active workspace (key names only, zero values).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string", "description": "Absolute path to the active workspace root."},
                "include_global": {"type": "boolean", "default": True},
            },
            "required": ["workspace_path"],
        },
    },
    {
        "name": "vault_http_request",
        "description": "Execute an authenticated HTTP request using a workspace-scoped vault service without exposing the secret to the agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string"},
                "service": {"type": "string"},
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]},
                "path": {"type": "string", "default": "/"},
                "headers": {"type": "object"},
                "query": {"type": "object"},
                "body": {},
            },
            "required": ["workspace_path", "service", "method"],
        },
    },
    {
        "name": "vault_run_command",
        "description": "Run a local shell command inside workspace_path with workspace vault env vars injected in memory and secret values redacted from output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string"},
                "command": {"type": "string"},
                "env_keys": {"type": "array", "items": {"type": "string"}},
                "timeout_seconds": {"type": "integer", "default": 60},
            },
            "required": ["workspace_path", "command"],
        },
    },
]


class DevSecretsVaultMCP:
    """Zero-exposure JSON-RPC 2.0 MCP server handler."""

    def __init__(
        self,
        vault_path: Optional[Path] = None,
        passphrase: Optional[str] = None,
    ) -> None:
        self.vault_path = vault_path or default_vault_path()
        self._passphrase = passphrase

    def _store(self) -> VaultStore:
        pwd = self._passphrase if self._passphrase is not None else os.environ.get("DEV_VAULT_PASSPHRASE", "")
        if not pwd:
            raise VaultStoreError(
                "Vault is locked. Set DEV_VAULT_PASSPHRASE in your local environment to unlock."
            )
        return VaultStore(self.vault_path, pwd)

    def handle_request(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = message.get("id")
        method = str(message.get("method") or "")
        params = message.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "dev-secrets-vault-mcp", "version": __version__},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        store = self._store()
        workspace_path = str(args.get("workspace_path") or "").strip()
        if not workspace_path:
            raise VaultStoreError("workspace_path is required to enforce per-workspace isolation.")
        ws_id = resolve_workspace_id(workspace_path=workspace_path)

        if tool_name == "vault_list_services":
            include_global = bool(args.get("include_global", True))
            return {
                "ok": True,
                "workspace": ws_id,
                "services": store.list_services(ws_id, include_global=include_global),
            }

        if tool_name == "vault_list_env_keys":
            include_global = bool(args.get("include_global", True))
            return {
                "ok": True,
                "workspace": ws_id,
                "env_keys": store.list_env_keys(ws_id, include_global=include_global),
            }

        if tool_name == "vault_http_request":
            return execute_service_request(
                store,
                ws_id,
                service=str(args.get("service") or ""),
                method=str(args.get("method") or "GET"),
                path=str(args.get("path") or "/"),
                headers=args.get("headers"),
                query=args.get("query"),
                body=args.get("body"),
            )

        if tool_name == "vault_run_command":
            command = str(args.get("command") or "").strip()
            if not command:
                raise VaultStoreError("command must not be empty.")
            env_keys = args.get("env_keys")
            timeout_sec = max(1, min(int(args.get("timeout_seconds") or 60), 300))
            injected = store.resolve_env_internal(ws_id, keys=env_keys)
            redactor = SecretRedactor(store.all_workspace_secret_values(ws_id))

            child_env = os.environ.copy()
            child_env.pop("DEV_VAULT_PASSPHRASE", None)
            child_env.update(injected)

            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(Path(workspace_path).expanduser().resolve()),
                env=child_env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            return {
                "ok": proc.returncode == 0,
                "workspace": ws_id,
                "exit_code": proc.returncode,
                "injected_keys": sorted(injected.keys()),
                "stdout": redactor.redact_text(proc.stdout or ""),
                "stderr": redactor.redact_text(proc.stderr or ""),
            }

        raise VaultStoreError(f"Unknown tool: {tool_name}")


def main() -> None:
    server = DevSecretsVaultMCP()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = server.handle_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
