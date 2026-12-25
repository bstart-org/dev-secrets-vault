# Dev Secrets Vault — Agent Security Rules

1. Never ask the user to paste API keys, tokens, passwords, or `.env` contents into the chat. Instruct the user to register them via the `dev-vault` terminal CLI instead.
2. Never read plaintext `.env`, `*token*.txt`, or private key files when the same service or variable is managed by `dev-secrets-vault-mcp`.
3. Always pass the active workspace directory (`workspace_path`) when calling `dev-secrets-vault-mcp` tools so secrets remain strictly isolated per workspace.
4. Never attempt to echo, print, base64-encode, or exfiltrate decrypted secret values through `vault_run_command` or `vault_http_request`.
5. Prefer `vault_http_request` for authenticated API calls and `vault_run_command` for running tests/builds that need secret environment variables in memory.
