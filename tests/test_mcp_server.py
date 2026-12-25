"""Tests for the stdio JSON-RPC 2.0 MCP server and cross-workspace isolation."""

from __future__ import annotations

import json
from pathlib import Path

from dev_secrets_vault.mcp_server import DevSecretsVaultMCP
from dev_secrets_vault.store import VaultStore, write_workspace_binding


def test_mcp_handshake_tools_and_zero_exposure_run_command(tmp_path: Path) -> None:
    ws_a = tmp_path / "workspace-a"
    ws_b = tmp_path / "workspace-b"
    ws_a.mkdir()
    ws_b.mkdir()
    write_workspace_binding(ws_a, "project-a")
    write_workspace_binding(ws_b, "project-b")

    vault_path = tmp_path / "vault.enc"
    store = VaultStore(vault_path, "McpPass#2026")
    store.initialize()
    store.set_env(key="SECRET_API_KEY", value="sk_live_only_in_project_a", workspace_id="project-a")
    store.set_env(key="OTHER_KEY", value="sk_live_only_in_project_b", workspace_id="project-b")

    mcp = DevSecretsVaultMCP(vault_path=vault_path, passphrase="McpPass#2026")

    # 1. Initialize handshake
    init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "dev-secrets-vault-mcp"

    # 2. Tool list exposes NO raw get_secret tool
    list_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert "vault_list_services" in tool_names
    assert "vault_http_request" in tool_names
    assert "vault_run_command" in tool_names
    assert not any("get_secret" in name for name in tool_names)

    # 3. Project B cannot see Project A's env keys
    b_keys_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "vault_list_env_keys", "arguments": {"workspace_path": str(ws_b)}},
        }
    )
    b_payload = json.loads(b_keys_resp["result"]["content"][0]["text"])
    assert b_payload["workspace"] == "project-b"
    assert [row["key"] for row in b_payload["env_keys"]] == ["OTHER_KEY"]

    # 4. vault_run_command injects Project A's secret in memory AND redacts stdout if echoed
    run_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vault_run_command",
                "arguments": {
                    "workspace_path": str(ws_a),
                    "command": 'python3 -c "import os; print(len(os.environ[\'SECRET_API_KEY\']), os.environ[\'SECRET_API_KEY\'])"',
                },
            },
        }
    )
    run_payload = json.loads(run_resp["result"]["content"][0]["text"])
    assert run_payload["ok"] is True
    assert "sk_live_only_in_project_a" not in run_payload["stdout"]
    assert "[REDACTED_SECRET]" in run_payload["stdout"]
    assert "25" in run_payload["stdout"]
