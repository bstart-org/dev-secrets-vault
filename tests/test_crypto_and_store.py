"""Unit tests for AES-256-GCM vault cryptography and per-workspace isolation."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from dev_secrets_vault.crypto import VaultCryptoError, decrypt_payload, encrypt_payload
from dev_secrets_vault.store import (
    VaultStore,
    VaultStoreError,
    resolve_workspace_id,
    write_workspace_binding,
)


def test_aes_gcm_roundtrip_and_tamper_detection() -> None:
    payload = {"schema_version": 1, "workspaces": {"alpha": {"env": {"TOKEN": "super-secret-123"}}}}
    blob = encrypt_payload(payload, "CorrectHorseBatteryStaple!")
    assert b"super-secret-123" not in blob
    assert decrypt_payload(blob, "CorrectHorseBatteryStaple!") == payload

    with pytest.raises(VaultCryptoError):
        decrypt_payload(blob, "WrongPassphrase!")

    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(VaultCryptoError):
        decrypt_payload(bytes(tampered), "CorrectHorseBatteryStaple!")


def test_strict_per_workspace_isolation_and_0600_permissions(tmp_path: Path) -> None:
    vault_file = tmp_path / "vault.enc"
    store = VaultStore(vault_file, "MasterPass#2026")
    store.initialize()

    mode = stat.S_IMODE(vault_file.stat().st_mode)
    assert mode == 0o600

    store.add_service(
        name="billing-api",
        base_url="https://api.alpha.example.com",
        auth_type="bearer",
        secret="alpha-secret-token-999",
        workspace_id="project-alpha",
    )
    store.set_env(key="DB_PASSWORD", value="alpha-db-pass", workspace_id="project-alpha")

    store.add_service(
        name="billing-api",
        base_url="https://api.beta.example.com",
        auth_type="bearer",
        secret="beta-secret-token-888",
        workspace_id="project-beta",
    )
    store.add_service(
        name="shared-cdn",
        base_url="https://api.cloudflare.com",
        auth_type="bearer",
        secret="global-cf-token-777",
        is_global=True,
    )

    # Metadata listing NEVER contains raw secrets
    alpha_svcs = store.list_services("project-alpha")
    assert [s["name"] for s in alpha_svcs] == ["billing-api", "shared-cdn"]
    assert "alpha-secret-token-999" not in str(alpha_svcs)
    assert "beta-secret-token-888" not in str(alpha_svcs)

    # Beta cannot see Alpha's env vars
    beta_env = store.resolve_env_internal("project-beta")
    assert "DB_PASSWORD" not in beta_env

    # Gamma cannot resolve Alpha's workspace-scoped service
    with pytest.raises(VaultStoreError):
        store.resolve_service_internal("project-gamma", "billing-api")


def test_workspace_binding_pointer_resolution(tmp_path: Path) -> None:
    proj = tmp_path / "my-repo"
    sub = proj / "src" / "app"
    sub.mkdir(parents=True)

    pointer = write_workspace_binding(proj, "custom-erp")
    assert pointer.is_file()
    assert resolve_workspace_id(workspace_path=str(sub)) == "custom-erp"
