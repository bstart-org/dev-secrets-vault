"""Authenticated encryption (Scrypt + AES-256-GCM) for vault.enc files."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC_HEADER = b"DVAULT01"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


class VaultCryptoError(Exception):
    """Raised when vault decryption or format validation fails."""


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit symmetric key from a passphrase using Scrypt."""
    if not passphrase or not passphrase.strip():
        raise VaultCryptoError("Vault passphrase must not be empty.")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=KEY_SIZE,
    )


def encrypt_payload(data: Dict[str, Any], passphrase: str) -> bytes:
    """Serialize and encrypt a JSON-compatible dictionary using AES-256-GCM."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(passphrase, salt)
    plaintext = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, MAGIC_HEADER)
    return MAGIC_HEADER + salt + nonce + ciphertext


def decrypt_payload(blob: bytes, passphrase: str) -> Dict[str, Any]:
    """Decrypt and deserialize an encrypted vault blob."""
    min_len = len(MAGIC_HEADER) + SALT_SIZE + NONCE_SIZE + 16
    if not blob or len(blob) < min_len or not blob.startswith(MAGIC_HEADER):
        raise VaultCryptoError("Invalid or corrupted vault file header.")
    offset = len(MAGIC_HEADER)
    salt = blob[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = blob[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = blob[offset:]

    key = derive_key(passphrase, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, MAGIC_HEADER)
    except InvalidTag as exc:
        raise VaultCryptoError("Invalid vault passphrase or tampered vault data.") from exc

    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultCryptoError("Vault payload is not valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise VaultCryptoError("Vault payload root must be a JSON object.")
    return parsed


def atomic_write_encrypted(path: Path, blob: bytes) -> None:
    """Atomically write an encrypted vault file with strict owner-only 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vault.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
