"""Secret-free account readiness checks; status never contacts a mailbox."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

try:
    from account_setup import read_config
    from windows_credentials import WindowsCredentials, credential_target
except ModuleNotFoundError:
    from src.account_setup import read_config
    from src.windows_credentials import WindowsCredentials, credential_target


def account_status(root: Path) -> dict:
    configurations = {}
    errors = []
    for tool in ("himalaya", "ortie"):
        try:
            configurations[tool] = read_config(
                root / f".state/config/{tool}/config.toml"
            )
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            configurations[tool] = {}
            errors.append(f"{tool}_config_invalid")
    accounts = []
    transports = configurations["himalaya"].get("accounts", {})
    aliases = list(dict.fromkeys(["gmail", "outlook", *transports]))
    for account in aliases:
        transport = transports.get(account, {})
        if "gmail" in transport or account == "gmail":
            provider, backend = "gmail", "gmail"
        elif "imap" in transport:
            provider, backend = "outlook-imap", "imap"
        else:
            provider, backend = "outlook", "msgraph"
        if account not in ("gmail", "outlook") and backend not in transport:
            continue
        oauth = configurations["ortie"].get("accounts", {}).get(account, {})
        configuration_ready = bool(
            isinstance(transport, dict)
            and transport.get(backend)
            and isinstance(oauth, dict)
            and oauth.get("client-id")
            and oauth.get("storage")
        )
        authorization = (
            token_status(root, account) if configuration_ready else "not_configured"
        )
        accounts.append(
            {
                "account": account,
                "provider": provider,
                "configuration_ready": configuration_ready,
                "authorization": authorization,
                "live_verified": False,
            }
        )
    return {
        "accounts": accounts,
        "configuration_errors": errors,
        "himalaya_configured": bool(configurations["himalaya"].get("accounts")),
        "ortie_configured": bool(configurations["ortie"].get("accounts")),
        "setup_command": ".\\scripts\\configure-account.ps1 -Provider gmail",
    }


def token_status(root: Path, provider: str) -> str:
    try:
        payload = WindowsCredentials().read(credential_target(provider, root=root))
        return "stored" if json.loads(payload).get("access_token") else "invalid"
    except OSError as exc:
        return "missing" if getattr(exc, "winerror", None) == 1168 else "unavailable"
    except (ValueError, AttributeError):
        return "invalid"
