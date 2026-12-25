---
name: dev-secrets-vault
description: Use the zero-exposure Dev Secrets Vault MCP server to inspect available workspace APIs/env keys, execute authenticated HTTP API requests without seeing raw tokens, and run local commands with workspace secrets injected in memory.
---

# Dev Secrets Vault — Agent Usage Guide

## Core Security Invariant

The `dev-secrets-vault-mcp` server **never returns raw secret values** to the agent. All secrets are stored in an AES-256-GCM encrypted vault (`vault.enc`) partitioned by workspace namespace.

## Available MCP Tools

1. **`vault_list_services(workspace_path)`**
   - Lists the configured API service names, auth schemes (`bearer`, `header`, `basic`, `query`), and `allowed_hosts` for the active workspace (plus opt-in `global` services).
   - Never returns tokens or passwords.

2. **`vault_list_env_keys(workspace_path)`**
   - Lists the environment variable names stored for the active workspace (keys only, zero values).

3. **`vault_http_request(workspace_path, service, method, path, headers?, query?, body?)`**
   - Executes an authenticated HTTP request against the service's `base_url` / `allowed_hosts`.
   - Injects the secret credential in memory, blocks requests to non-allowlisted hosts (anti-SSRF / anti-exfiltration), and recursively redacts any secret values from the HTTP response before returning it.

4. **`vault_run_command(workspace_path, command, env_keys?)`**
   - Executes a local command inside `workspace_path` with the requested (or all workspace) decrypted environment variables injected in memory.
   - Automatically redacts secret values from `stdout` and `stderr` before returning output.

## Onboarding a Missing Secret

If a required service or env key is not listed by `vault_list_services` / `vault_list_env_keys`, do **not** ask the user to paste the secret in chat. Instead, give the user the exact CLI command to run in their own terminal:

```bash
dev-vault add-service --workspace <workspace_id> --name <service> --base-url https://api.example.com --auth bearer
dev-vault set-env --workspace <workspace_id> --key MY_API_KEY
```
