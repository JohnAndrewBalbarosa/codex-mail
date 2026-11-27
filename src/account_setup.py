"""Configure native Gmail/Graph transport and authorize through Ortie."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

try:
    from oauth_authorization import authorize_account
    from windows_credentials import (
        WindowsCredentials,
        credential_target,
        validate_account_alias,
    )
except ModuleNotFoundError:
    from src.oauth_authorization import authorize_account
    from src.windows_credentials import (
        WindowsCredentials,
        credential_target,
        validate_account_alias,
    )

ROOT = Path(__file__).resolve().parents[1]
# Public desktop application; not user credentials. Official Ortie v2.2.0 recipe:
# https://github.com/pimalaya/ortie/blob/v2.2.0/README.md#google
THUNDERBIRD_CLIENT = {
    "client_id": "406964657835-aq8lmia8j95dhl1a2bvharmfk3t1hgqj.apps.googleusercontent.com",
    "client_secret": "kSmqreRr0qwBWJgbf5Y-PjSU",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("gmail", "outlook"), required=True)
    parser.add_argument("--oauth-client-file", type=Path)
    parser.add_argument("--account", type=validate_account_alias)
    parser.add_argument("--browser-profile", type=Path)
    parser.add_argument("--authorize-only", action="store_true")
    parser.add_argument("--configure-only", action="store_true")
    args = parser.parse_args()
    account = args.account or args.provider
    if args.authorize_only and args.configure_only:
        parser.error("Choose one setup mode.")
    from mailctl import Audit, load_policy

    audit = Audit(str(uuid.uuid4()), load_policy())
    try:
        # Mental model: save metadata and credential commands, then grant access.
        if not args.authorize_only:
            configure_account(
                ROOT,
                args.provider,
                WindowsCredentials(),
                args.oauth_client_file,
                account=account,
            )
            audit.emit(
                "lifecycle",
                "mail.account.configure.completed",
                "success",
                provider=args.provider,
            )
        if not args.configure_only:
            verify_account_provider(ROOT, account, args.provider)
            print(
                "Tapusin ang sign-in at consent sa browser. Walang email na ipapadala.",
                flush=True,
            )
            authorize_account(
                ROOT,
                args.provider,
                audit,
                account=account,
                browser_profile=args.browser_profile,
            )
            token = WindowsCredentials().read(credential_target(account, root=ROOT))
            if not json.loads(token).get("access_token"):
                raise ValueError("Authorization did not store an access token.")
            audit.emit(
                "lifecycle",
                "mail.account.authorize.completed",
                "success",
                provider=args.provider,
            )
        print(
            json.dumps(
                {
                    "configured": True,
                    "provider": args.provider,
                    "account": account,
                    "authorized": not args.configure_only,
                    "sent": False,
                }
            )
        )
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as exc:
        audit.emit(
            "lifecycle",
            "mail.account.setup.failed",
            "failure",
            severity="error",
            provider=args.provider,
            error_type=type(exc).__name__,
        )
        print(
            json.dumps(
                {
                    "error": "Account setup did not complete; retry with -AuthorizeOnly if config exists.",
                    "error_type": type(exc).__name__,
                    # Allowlisted provider codes only (e.g. AADSTS65001, access_denied).
                    "provider_error_codes": getattr(exc, "codes", []),
                    "correlation_id": audit.correlation_id,
                }
            ),
            file=sys.stderr,
        )
        return 1


def verify_account_provider(root: Path, account: str, provider: str) -> None:
    transport = read_config(root / ".state/config/himalaya/config.toml")
    backend = "gmail" if provider == "gmail" else "msgraph"
    if backend not in transport.get("accounts", {}).get(account, {}):
        raise ValueError("Account alias is not configured for the selected provider.")


def configure_account(
    root: Path,
    provider: str,
    store: WindowsCredentials,
    oauth_client_file: Path | None = None,
    *,
    account: str | None = None,
) -> None:
    account = validate_account_alias(account or provider)
    paths = [
        root / ".state/config/ortie/config.toml",
        root / ".state/config/himalaya/config.toml",
    ]
    existing = [read_config(path) for path in paths]
    if any(account in config.get("accounts", {}) for config in existing):
        raise ValueError(
            "Account already exists; use -AuthorizeOnly to resume without overwriting it."
        )
    client = load_oauth_client(provider, oauth_client_file)
    fragments = account_fragments(root, provider, client["client_id"], account=account)
    documents = []
    for path, fragment in zip(paths, fragments):
        original = path.read_text(encoding="utf-8-sig") if path.exists() else ""
        text = original.rstrip() + "\n\n" + fragment
        tomllib.loads(text)  # Reject malformed/duplicate tables before any write.
        documents.append((path, original if path.exists() else None, text))
    target = credential_target(account, client=True, root=root)
    try:
        previous_client = store.read(target)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1168:
            raise
        previous_client = None
    store.write(target, json.dumps(client).encode())
    try:
        for path, original, text in documents:
            if original is not None:
                backup = path.with_name(f"config.{uuid.uuid4().hex}.bak")
                backup.write_text(original, encoding="utf-8")
            write_config(path, text)
    except OSError:
        for path, original, _ in documents:
            if original is None:
                path.unlink(missing_ok=True)
            else:
                write_config(path, original)
        if previous_client is None:
            store.delete(target)
        else:
            store.write(target, previous_client)
        raise


def read_config(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}


def load_oauth_client(provider: str, path: Path | None) -> dict[str, str]:
    if path is None:
        if provider != "gmail":
            raise ValueError(
                "Outlook requires a registered Microsoft Graph OAuth client file."
            )
        return dict(THUNDERBIRD_CLIENT)
    if path.stat().st_size > 65536:
        raise ValueError("OAuth client metadata exceeds the input limit.")
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, dict):
        raise TypeError("OAuth client metadata must be a JSON object.")
    client = document.get("installed", document)
    if (
        not isinstance(client, dict)
        or not isinstance(client.get("client_id"), str)
        or not client["client_id"]
    ):
        raise ValueError("OAuth Desktop client_id is required.")
    secret = client.get("client_secret", "")
    if not isinstance(secret, str):
        raise TypeError("OAuth client_secret must be a string.")
    return {"client_id": client["client_id"], "client_secret": secret}


def account_fragments(
    root: Path,
    provider: str,
    client_id: str,
    *,
    account: str | None = None,
) -> tuple[str, str]:
    account = validate_account_alias(account or provider)
    helper = str(root / "src/windows_credentials.py")
    python = sys.executable
    command = [python, helper, "read", "--account", account]
    secret_command = [
        python,
        helper,
        "client-secret",
        "--account",
        account,
        "--client",
    ]
    write_command = [python, helper, "write", "--account", account]
    token_command = [
        str(root / ".tools/bin/ortie.exe"),
        "--config",
        ".state/config/ortie/config.toml",
        "--account",
        account,
        "token",
        "show",
        "--auto-refresh",
    ]
    if provider == "gmail":
        authorization = "https://accounts.google.com/o/oauth2/v2/auth"
        token = "https://oauth2.googleapis.com/token"
        scopes = [
            "https://mail.google.com/"
        ]  # Verified scope for the documented Thunderbird app.
        extras = 'extras.access_type = "offline"\nextras.prompt = "consent"\n'
        backend = "gmail"
    else:
        authorization = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        token = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        scopes = [
            "https://graph.microsoft.com/User.Read",
            "https://graph.microsoft.com/Mail.ReadWrite",
            "https://graph.microsoft.com/Mail.Send",
            "offline_access",
        ]
        extras = ""
        backend = "msgraph"
    ortie = (
        f"[accounts.{account}]\nclient-id = {json.dumps(client_id)}\n"
        f"client-secret.command = {json.dumps(secret_command)}\n"
        'grant = "authorization-code"\npkce = "s256"\nauto-refresh = true\n'
        f"endpoints.authorization = {json.dumps(authorization)}\n"
        f'endpoints.token = {json.dumps(token)}\nendpoints.redirection = "http://localhost"\n'
        f"scopes = {json.dumps(scopes)}\n{extras}"
        f"storage.read.command = {json.dumps(command)}\n"
        f"storage.write.command = {json.dumps(write_command)}\n"
    )
    himalaya = (
        f'[accounts.{account}]\n{backend}.user-id = "me"\n'
        f"{backend}.auth.token.command = {json.dumps(token_command)}\n"
    )
    if provider == "gmail":
        for alias, label in (
            ("inbox", "INBOX"),
            ("sent", "SENT"),
            ("drafts", "DRAFT"),
            ("trash", "TRASH"),
            ("spam", "SPAM"),
        ):
            himalaya += f'mailbox.alias.{alias} = "{label}"\n'
    return ortie, himalaya


def write_config(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".config-{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
