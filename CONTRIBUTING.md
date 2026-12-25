# Contributing to Dev Secrets Vault

Thank you for helping build a safer secrets workflow for the AI coding agent community!

## Development Setup

```bash
git clone https://github.com/bstart-org/dev-secrets-vault.git
cd dev-secrets-vault
uv run --with cryptography --with pytest pytest -q
```

## Contribution Guidelines

1. **Zero-Exposure Invariant:** Never add an MCP tool that returns raw decrypted secret values to the LLM.
2. **Per-Workspace Isolation:** Any new feature MUST enforce strict workspace namespace isolation and include cross-workspace refusal tests.
3. **Host Allowlist:** Any HTTP or network proxy feature MUST verify target hosts against the service's explicit allowlist before attaching credentials.
4. **Tests Required:** Every PR must pass `pytest -q` in GitHub Actions CI.
5. **Commit Style:** Use Conventional Commits in English (`feat:`, `fix:`, `security:`, `docs:`, `test:`).

## Ideas for Community Contributions

- Native OS Keychain / Credential Manager passphrase unlock (`keyring` optional backend)
- Additional auth schemes (OAuth2 client_credentials refresh, mTLS client certs, AWS SigV4, HMAC)
- Optional external vault sync adapters (1Password, Bitwarden, Infisical, Doppler)
- Provider presets for popular cloud & dev APIs
