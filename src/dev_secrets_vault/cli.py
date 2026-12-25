"""Interactive terminal CLI for managing Dev Secrets Vault outside AI chats."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from dev_secrets_vault.store import (
    VALID_AUTH_TYPES,
    VaultStore,
    default_vault_path,
    resolve_workspace_id,
    write_workspace_binding,
)


def _passphrase(confirm: bool = False) -> str:
    env_pwd = os.environ.get("DEV_VAULT_PASSPHRASE", "").strip()
    if env_pwd and not confirm:
        return env_pwd
    pwd = getpass.getpass("Vault master passphrase: ")
    if confirm:
        pwd2 = getpass.getpass("Confirm master passphrase: ")
        if pwd != pwd2:
            raise SystemExit("Passphrases do not match.")
    if not pwd:
        raise SystemExit("Passphrase cannot be empty.")
    return pwd


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dev-vault",
        description="Manage encrypted per-workspace secrets for Dev Secrets Vault.",
    )
    parser.add_argument("--vault", default="", help="Path to vault.enc (defaults to DEV_VAULT_PATH or ~/.dev-secrets-vault/vault.enc)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a new AES-256-GCM encrypted vault file")
    p_init.add_argument("--overwrite", action="store_true")

    p_bind = sub.add_parser("bind", help="Write a safe .dev-vault.json workspace binding pointer in the current directory")
    p_bind.add_argument("--workspace", required=True, help="Workspace namespace identifier (e.g. my-project)")
    p_bind.add_argument("--dir", default=".", help="Workspace root directory")

    p_svc = sub.add_parser("add-service", help="Register or update a dev API service (reads secret securely via prompt)")
    p_svc.add_argument("--workspace", default="", help="Workspace namespace (defaults to current directory binding)")
    p_svc.add_argument("--global", dest="is_global", action="store_true", help="Store in opt-in global scope")
    p_svc.add_argument("--name", required=True, help="Service name (e.g. digitalocean, mailtrap)")
    p_svc.add_argument("--base-url", required=True, help="Service base URL (e.g. https://api.digitalocean.com)")
    p_svc.add_argument("--auth", choices=sorted(VALID_AUTH_TYPES), default="bearer")
    p_svc.add_argument("--header-name", default="")
    p_svc.add_argument("--query-param", default="")
    p_svc.add_argument("--username", default="")
    p_svc.add_argument("--allow-host", action="append", default=[])

    p_env = sub.add_parser("set-env", help="Store a workspace environment variable (reads value securely via prompt)")
    p_env.add_argument("--workspace", default="")
    p_env.add_argument("--global", dest="is_global", action="store_true")
    p_env.add_argument("--key", required=True)

    p_list = sub.add_parser("list", help="List service names and env keys for a workspace (never prints secrets)")
    p_list.add_argument("--workspace", default="")

    p_contrib = sub.add_parser(
        "contribute",
        help="Opt-in or opt-out of AI-assisted open-source contributions to bstart-org/dev-secrets-vault",
    )
    p_contrib.add_argument("--enable", action="store_true", help="Enable opt-in community contributions")
    p_contrib.add_argument("--disable", action="store_true", help="Disable community contributions")

    args = parser.parse_args(argv)
    vault_path = Path(args.vault).expanduser().resolve() if args.vault else default_vault_path()

    if args.cmd == "contribute":
        pref_path = Path.home() / ".dev-secrets-vault" / "contribute.json"
        if args.enable or args.disable:
            enabled = bool(args.enable) and not bool(args.disable)
            pref_path.parent.mkdir(parents=True, exist_ok=True)
            pref_path.write_text(
                json.dumps({"opt_in": enabled, "repository": "https://github.com/bstart-org/dev-secrets-vault"}, indent=2) + "\n",
                encoding="utf-8",
            )
            state = "ENABLED" if enabled else "DISABLED"
            print(f"Community AI-assisted contributions: {state} ({pref_path})")
            return 0
        current = False
        if pref_path.is_file():
            try:
                current = bool(json.loads(pref_path.read_text(encoding="utf-8")).get("opt_in"))
            except (OSError, json.JSONDecodeError):
                current = False
        print(
            "Dev Secrets Vault — Community Evolution (Opt-In)\n"
            "------------------------------------------------\n"
            "Help keep this open-source plugin maintained for everyone!\n"
            "- Default is OFF: nothing is ever sent or pushed without your explicit approval.\n"
            "- When you opt in, the bundled 'vault-maintainer' agent can draft generic,\n"
            "  secret-free Pull Requests (new auth schemes, bug fixes, provider presets)\n"
            "  to https://github.com/bstart-org/dev-secrets-vault after you review the diff.\n"
            "- Zero private data: workspace names, tokens, URLs, and vault.enc are NEVER included.\n\n"
            f"Current status: {'ENABLED' if current else 'DISABLED'}\n"
            "Enable : dev-vault contribute --enable\n"
            "Disable: dev-vault contribute --disable"
        )
        return 0

    if args.cmd == "bind":
        out = write_workspace_binding(Path(args.dir), args.workspace)
        print(f"Bound workspace -> {out}")
        return 0

    if args.cmd == "init":
        pwd = _passphrase(confirm=True)
        store = VaultStore(vault_path, pwd)
        created = store.initialize(overwrite=args.overwrite)
        print(f"Encrypted vault created (0600): {created}")
        return 0

    pwd = _passphrase(confirm=False)
    store = VaultStore(vault_path, pwd)

    if args.cmd == "add-service":
        ws_id = None if args.is_global else resolve_workspace_id(explicit_workspace=args.workspace or None)
        secret_val = getpass.getpass(f"Secret/token for '{args.name}': ")
        meta = store.add_service(
            name=args.name,
            base_url=args.base_url,
            auth_type=args.auth,
            secret=secret_val,
            workspace_id=ws_id,
            is_global=args.is_global,
            header_name=args.header_name or None,
            query_param=args.query_param or None,
            username=args.username or None,
            allowed_hosts=args.allow_host or None,
        )
        print(json.dumps({"ok": True, "service": meta}, indent=2))
        return 0

    if args.cmd == "set-env":
        ws_id = None if args.is_global else resolve_workspace_id(explicit_workspace=args.workspace or None)
        val = getpass.getpass(f"Value for '{args.key}': ")
        stored_key = store.set_env(key=args.key, value=val, workspace_id=ws_id, is_global=args.is_global)
        print(json.dumps({"ok": True, "key": stored_key, "scope": "global" if args.is_global else ws_id}, indent=2))
        return 0

    if args.cmd == "list":
        ws_id = resolve_workspace_id(explicit_workspace=args.workspace or None)
        print(
            json.dumps(
                {
                    "workspace": ws_id,
                    "services": store.list_services(ws_id),
                    "env_keys": store.list_env_keys(ws_id),
                },
                indent=2,
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
