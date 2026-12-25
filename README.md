# Dev Secrets Vault — Zero-Exposure Encrypted Vault & MCP Proxy

**Dev Secrets Vault** is an open-source plugin for **Google Antigravity** (and any MCP-compatible coding agent) that stores development API keys and `.env` variables inside a single portable **AES-256-GCM** encrypted file (`vault.enc`), strictly **isolated per workspace**.

AI agents can list configured services, execute authenticated HTTP API requests, and run local commands with environment variables injected in memory — **without ever seeing a raw secret value**.

## Why Dev Secrets Vault?

- **Zero Exposure to LLMs:** There is no `get_secret` tool. Authentication headers are injected inside the local MCP server process, and responses/stdout are recursively redacted before returning to the agent.
- **Strict Per-Workspace Isolation:** Every project gets its own namespace (bound via a committable `.dev-vault.json` pointer or directory name). An agent in Workspace A can never read or call Workspace B's credentials. Optional `--global` services are strictly opt-in.
- **Anti-SSRF Host Allowlist:** Every API service is locked to its declared `base_url` / `allowed_hosts`, blocking credential exfiltration to arbitrary hosts.
- **Portable Across Computers:** Because `vault.enc` is authenticated-encrypted (Scrypt + AES-256-GCM, mode `0600`), you can safely sync the single encrypted file across your machines via Google Drive, iCloud, Dropbox, or a private Git repo — without ever placing plaintext `.env` or token files in cloud storage.

## Quick Start

### 1. Install the Plugin in Antigravity

Clone into your Antigravity plugins directory:

```bash
git clone https://github.com/bstart-org/dev-secrets-vault.git ~/.gemini/config/plugins/dev-secrets-vault
```

Or install locally for a single workspace under `.agents/plugins/dev-secrets-vault`.

### 2. Initialize Your Encrypted Vault (in your terminal — never in chat)

```bash
uv run --with cryptography python3 -m dev_secrets_vault.cli init
```

### 3. Bind a Workspace & Register a Dev API

```bash
# Inside your project directory (creates safe-to-commit .dev-vault.json with workspace ID only)
uv run --with cryptography python3 -m dev_secrets_vault.cli bind --workspace my-project

# Add an API service (prompts securely via getpass — never echoed or stored in shell history)
uv run --with cryptography python3 -m dev_secrets_vault.cli add-service \
  --workspace my-project \
  --name staging-api \
  --base-url https://api.staging.example.com \
  --auth bearer

# Store a workspace .env variable
uv run --with cryptography python3 -m dev_secrets_vault.cli set-env \
  --workspace my-project \
  --key DATABASE_URL
```

### 4. Unlock & Use with Antigravity

Export `DEV_VAULT_PASSPHRASE` in your local shell/session (or configure it in your Antigravity plugin settings) and enable **Dev Secrets Vault** in **Plugins**.

## Running Tests

```bash
uv run --with cryptography --with pytest pytest -q
```

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security vulnerability responsibly, see [SECURITY.md](SECURITY.md).
- Licensed under [MIT](LICENSE).
