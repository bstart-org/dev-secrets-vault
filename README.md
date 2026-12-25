# Dev Secrets Vault — Zero-Exposure Encrypted Vault & MCP Proxy

> **Let AI coding agents call your dev APIs and run your tests — without ever seeing a single secret, token, or `.env` value.**

**Dev Secrets Vault** is a lightweight, local-first, open-source plugin for **Google Antigravity** (and any MCP-compatible coding agent) that stores development API keys and environment variables inside a single portable **AES-256-GCM** encrypted file (`vault.enc`), strictly **isolated per workspace**.

---

## The Problem

Every developer working with AI coding agents (Antigravity, Claude Code, Cursor, Windsurf) hits the same daily security vs. productivity dilemma:

1. **Plaintext `.env` and `*token*.txt` files in the workspace are a leak waiting to happen:** agents read workspace files into LLM context windows, accidentally echo secrets into chat logs, or risk committing tokens to Git.
2. **Working across multiple computers breaks your flow:** IDEs intentionally never sync `.env` files, private keys, or local tokens between machines — forcing you to manually copy sensitive files across laptops or store plaintext credentials in cloud folders.
3. **One leaked credential shouldn't expose every project:** when an agent works on Project A, it should have **zero visibility** into Project B's APIs or database passwords.
4. **Secret scanners only warn *after* a leak:** catching a leaked token in CI is too late if it was already sent to an LLM or exfiltrated by an untrusted prompt.

## The Solution: Zero-Exposure Architecture

**Dev Secrets Vault** keeps your credentials encrypted at rest (`Scrypt + AES-256-GCM`, mode `0600`) and puts a local **MCP Proxy** between the AI agent and your external APIs / local commands. There is **no `get_secret` tool** — the LLM never receives raw tokens.

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Never sees raw secrets)"] -->|"vault_http_request(workspace, service, path)"| MCP["Dev Secrets Vault MCP<br/>(Local Stdio Server)"]
    Vault[("vault.enc<br/>AES-256-GCM · 0600<br/>Isolated per Workspace")] -->|"Decrypt in memory"| MCP
    MCP -->|"1. Verify Workspace Namespace<br/>2. Enforce Host Allowlist (Anti-SSRF)<br/>3. Inject Auth Header"| API["Dev / Cloud API<br/>(DigitalOcean, Mailtrap, Stripe, ...)"]
    API -->|"HTTP Response"| Redactor["SecretRedactor<br/>(Scrubs raw, URL & Base64 secrets)"]
    Redactor -->|"Sanitized Response<br/>[REDACTED_SECRET]"| Agent
```

### How It Compares

| Approach | Agent never sees raw token? | Per-workspace isolation? | Safe to sync across PCs? | Free & Local-First? |
| :--- | :---: | :---: | :---: | :---: |
| Plaintext `.env` / `token.txt` in repo | No | Partial | No (high leak risk) | Yes |
| Secret scanners (post-leak detection) | No | No | No | Varies |
| Paid Cloud Vault SaaS | Partial | Yes | Yes | No (account/pricing) |
| **Dev Secrets Vault (MCP Proxy)** | **Yes (Zero-Exposure)** | **Yes (strict namespaces)** | **Yes (1 encrypted `vault.enc`)** | **Yes (MIT, zero SaaS)** |

---

## Key Security Guarantees

- **Zero Exposure to LLMs:** No `get_secret` tool exists. Auth headers (`Bearer`, custom header, `Basic`, query param) are injected in memory inside the local MCP server, and both HTTP responses and command `stdout`/`stderr` are scrubbed recursively (raw, URL-encoded, and Base64 variants) before returning to the agent.
- **Strict Per-Workspace Isolation:** Every project gets its own namespace (bound via a safe-to-commit `.dev-vault.json` pointer containing only the workspace ID, or the directory name). An agent in Workspace A can never list, call, or inject Workspace B's credentials. Shared services require explicit `--global` opt-in.
- **Anti-SSRF Host Allowlist:** Outbound `vault_http_request` calls are locked to each service's declared `allowed_hosts` and reject URL userinfo smuggling — preventing prompt-injection exfiltration to attacker hosts.
- **Portable Across Machines:** Because `vault.enc` is authenticated-encrypted (`Scrypt + AES-256-GCM`, `0600`), you can safely sync the single encrypted file across your computers via Google Drive, iCloud, Dropbox, or a private repository without ever putting plaintext credentials in cloud storage.

---

## Quick Start

### 1. Install the Plugin in Google Antigravity

Clone into your Antigravity plugins directory:

```bash
git clone https://github.com/bstart-org/dev-secrets-vault.git ~/.gemini/config/plugins/dev-secrets-vault
```

Or install locally for a single workspace under `.agents/plugins/dev-secrets-vault`.

### 2. Initialize Your Encrypted Vault (in your terminal — never in chat)

```bash
PYTHONPATH=~/.gemini/config/plugins/dev-secrets-vault/src \
  uv run --with cryptography python3 -m dev_secrets_vault.cli init
```

### 3. Bind a Workspace & Register a Dev API

```bash
# Inside your project directory (creates safe-to-commit .dev-vault.json with workspace ID only)
PYTHONPATH=~/.gemini/config/plugins/dev-secrets-vault/src \
  uv run --with cryptography python3 -m dev_secrets_vault.cli bind --workspace my-project

# Add an API service (reads secret securely via hidden getpass prompt)
PYTHONPATH=~/.gemini/config/plugins/dev-secrets-vault/src \
  uv run --with cryptography python3 -m dev_secrets_vault.cli add-service \
  --workspace my-project \
  --name staging-api \
  --base-url https://api.staging.example.com \
  --auth bearer

# Store a workspace .env variable
PYTHONPATH=~/.gemini/config/plugins/dev-secrets-vault/src \
  uv run --with cryptography python3 -m dev_secrets_vault.cli set-env \
  --workspace my-project \
  --key DATABASE_URL
```

### 4. Unlock & Use with Antigravity

Set `DEV_VAULT_PASSPHRASE` in your local environment and enable **Dev Secrets Vault** under **Plugins** in Antigravity.

---

## Community-Driven Evolution (Optional Opt-In)

Open-source security tools thrive when the community maintains and audits them together. **Dev Secrets Vault** ships with an optional, transparent **opt-in** workflow and a bundled `vault-maintainer` specialist agent:

- **Off by default:** Nothing is ever pushed, forked, or submitted without your explicit opt-in and review.
- **How it works:** Run `dev-vault contribute` to read the privacy contract and opt in (`dev-vault contribute --enable`). Whenever you hit a missing auth scheme, provider preset, or bug, you can ask the bundled `vault-maintainer` agent to implement the generic fix, run `pytest`, verify zero private data is included, and prepare a Pull Request to `bstart-org/dev-secrets-vault`.
- **Strict Zero-Leak Rule:** Workspace names, internal URLs, tokens, `.env` values, and `vault.enc` are **never** included in any contribution. All PRs are gated by automated CI and maintainer review.

## Open Roadmap (Contributions Welcome!)

- [ ] **v0.2:** Native OS Keychain unlock (macOS Keychain, Windows Credential Manager, Linux Secret Service)
- [ ] **v0.2:** `dev-vault import-env .env` one-command migration helper
- [ ] **v0.3:** Provider presets (`digitalocean`, `cloudflare`, `mailtrap`, `stripe`, `github`) & OAuth2 / mTLS / AWS SigV4 auth schemes
- [ ] **v0.4:** Optional sync adapters (1Password, Bitwarden, Infisical, Doppler)

## Running Tests

```bash
PYTHONPATH=src uv run --with cryptography --with pytest pytest -q
```

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security vulnerability responsibly, see [SECURITY.md](SECURITY.md).
- Licensed under [MIT](LICENSE).
