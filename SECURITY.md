# Security Policy

## Threat Model & Core Guarantees

`dev-secrets-vault` is designed around four security invariants:

1. **Authenticated Encryption at Rest:** Vault files use `scrypt` (`N=2^15`, `r=8`, `p=1`, 16-byte random salt) + `AES-256-GCM` (12-byte random nonce) with file permissions locked to `0600` (owner read/write only).
2. **Zero-Exposure to AI Models:** The MCP server exposes no secret-reading tool. Secrets are injected in memory for allowlisted HTTP calls or subprocess execution, and outputs are scrubbed by `SecretRedactor`.
3. **Strict Per-Workspace Isolation:** Secrets are partitioned by workspace namespace; cross-workspace lookups are refused.
4. **Anti-SSRF Host Binding:** Outbound `vault_http_request` calls reject any host outside the service's declared `allowed_hosts` (and reject URL credential/scheme smuggling).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via GitHub Security Advisories on this repository or email `suporte@softpax.com.br` with `[SECURITY] dev-secrets-vault` in the subject line.
