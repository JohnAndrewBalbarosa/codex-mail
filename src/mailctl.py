from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any

try:
    from account_status import account_status
    from providers.base import ProviderCallFailed, ProviderCallTimeout
    from providers.himalaya_transport import HimalayaTransport
    from providers.registry import ProviderRegistry
except ModuleNotFoundError:  # Imported as src.mailctl during tests.
    from src.account_status import account_status
    from src.providers.base import ProviderCallFailed, ProviderCallTimeout
    from src.providers.himalaya_transport import HimalayaTransport
    from src.providers.registry import ProviderRegistry


ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".state"
BIN = ROOT / ".tools" / "bin"
CONFIG = ROOT / "config" / "policy.json"
HIMALAYA_CONFIG = STATE / "config" / "himalaya" / "config.toml"
ORTIE_CONFIG = STATE / "config" / "ortie" / "config.toml"
OBS = Path(os.environ.get("CODEX_OBS_CMD", Path.home() / ".codex-shared" / "tools" / "observability-hub" / "obs.cmd"))
SECRET_PATTERN = re.compile(
    r"(?i)(bearer\s+[a-z0-9._~+/=-]+|access[_ -]?token\s*[:=]\s*\S+|"
    r"refresh[_ -]?token\s*[:=]\s*\S+|client[_ -]?secret\s*[:=]\s*\S+)"
)
EMAIL_PATTERN = re.compile(r"(?i)(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-z]{2,}(?![\w.-])")


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def redact(value: str) -> str:
    value = SECRET_PATTERN.sub("[REDACTED_SECRET]", value)
    return EMAIL_PATTERN.sub("[REDACTED_EMAIL]", value)


def load_policy() -> dict[str, Any]:
    return json.loads(CONFIG.read_text(encoding="utf-8"))


class Audit:
    def __init__(self, correlation_id: str, policy: dict[str, Any]) -> None:
        self.correlation_id = correlation_id
        self.policy = policy
        self.log_dir = STATE / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def _rotate(self, path: Path) -> None:
        if not path.exists() or path.stat().st_size < int(self.policy["log_max_bytes"]):
            return
        oldest = path.with_suffix(path.suffix + ".2")
        previous = path.with_suffix(path.suffix + ".1")
        oldest.unlink(missing_ok=True)
        if previous.exists():
            previous.replace(oldest)
        path.replace(previous)

    def emit(self, stream: str, event: str, outcome: str, **fields: Any) -> None:
        path = self.log_dir / f"{stream}.jsonl"
        self._rotate(path)
        record = {
            "timestamp": utc_now(),
            "severity": fields.pop("severity", "info"),
            "component": "mailctl",
            "operation": event,
            "event": event,
            "correlation_id": self.correlation_id,
            "outcome": outcome,
            **fields,
        }
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n")
        self._emit_global(event, outcome)

    @staticmethod
    def _emit_global(event: str, outcome: str) -> None:
        if not OBS.exists():
            return
        outcome_code = "1" if outcome == "success" else "2" if outcome == "blocked" else "3"
        try:
            subprocess.run(
                [str(OBS), "event", "emit", "--code", event, "--component", "mailctl",
                 "--severity", "1" if outcome == "success" else "3", "--outcome", outcome_code],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def stable_hash(value: str) -> str:
    salt_path = STATE / "security" / "audit-salt.bin"
    salt_path.parent.mkdir(parents=True, exist_ok=True)
    if not salt_path.exists():
        salt_path.write_bytes(secrets.token_bytes(32))
    return hashlib.sha256(salt_path.read_bytes() + value.lower().encode()).hexdigest()[:16]


def output(value: Any) -> None:
    print(json.dumps(value, separators=(",", ":"), ensure_ascii=False))


def bounded_provider_json(raw: str, max_text_chars: int) -> str:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return raw[:max_text_chars]

    text_keys = {"body", "content", "html", "text", "html_body", "text_body"}

    def visit(node: Any, key: str = "") -> Any:
        if isinstance(node, dict):
            return {name: visit(child, name.lower()) for name, child in node.items()}
        if isinstance(node, list):
            return [visit(child, key) for child in node]
        if isinstance(node, str) and key in text_keys and len(node) > max_text_chars:
            return node[:max_text_chars] + "...[TRUNCATED]"
        return node

    return json.dumps(visit(value), separators=(",", ":"), ensure_ascii=False)


def himalaya_env() -> dict[str, str]:
    env = os.environ.copy()
    env["XDG_CONFIG_HOME"] = str(STATE / "config")
    env["ORTIE_CONFIG"] = str(ORTIE_CONFIG.relative_to(ROOT))
    return env


def provider_registry(audit: Audit) -> ProviderRegistry:
    transport = HimalayaTransport(
        executable=BIN / "himalaya.exe",
        config=HIMALAYA_CONFIG,
        root=ROOT,
        environment=himalaya_env,
        redact=redact,
    )
    return ProviderRegistry(transport, audit)


def resolve_provider(
    args: argparse.Namespace,
    audit: Audit,
    *,
    account: str | None = None,
    requested_provider: str | None = None,
):
    selected_account = account if account is not None else args.account
    selected_provider = requested_provider
    if selected_provider is None:
        selected_provider = getattr(args, "provider", None)
    return provider_registry(audit).resolve(selected_account, selected_provider)


def validate_address(address: str) -> str:
    _, parsed = parseaddr(address)
    if not parsed or "@" not in parsed or "\r" in address or "\n" in address:
        raise ValueError("Invalid email address.")
    return address


def validate_recipients(values: list[str], policy: dict[str, Any], audit: Audit) -> list[str]:
    addresses = [validate_address(value) for value in values]
    if not addresses:
        raise ValueError("At least one recipient is required.")
    if len(addresses) > int(policy["max_recipients"]):
        audit.emit("security", "mail.security.recipient_count.blocked", "blocked", severity="warning",
                   recipient_count=len(addresses))
        raise ValueError("Recipient count exceeds policy.")
    trusted = {domain.lower() for domain in policy["trusted_recipient_domains"]}
    domains = sorted({parseaddr(value)[1].rsplit("@", 1)[1].lower() for value in addresses})
    unfamiliar = domains if not trusted else [domain for domain in domains if domain not in trusted]
    if trusted and unfamiliar and policy["block_untrusted_recipient_domains"]:
        audit.emit("security", "mail.security.recipient_domain.blocked", "blocked", severity="warning",
                   recipient_count=len(addresses), unfamiliar_domain_count=len(unfamiliar))
        raise ValueError("A recipient domain is not trusted by policy.")
    audit.emit("security", "mail.security.recipients.checked", "success",
               recipient_count=len(addresses), recipient_hashes=[stable_hash(v) for v in addresses],
               unfamiliar_domain_count=len(unfamiliar))
    return addresses


def validate_body_file(raw_path: str, policy: dict[str, Any], audit: Audit) -> Path:
    path = Path(raw_path).resolve(strict=True)
    denied_roots = [(ROOT / ".tools").resolve(), (STATE / "config").resolve()]
    if not path.is_file() or path.is_symlink() or ROOT.resolve() not in path.parents:
        raise ValueError("Body file must be a regular project-local file.")
    if any(root == path or root in path.parents for root in denied_roots):
        raise ValueError("Body file cannot come from tool or authentication configuration directories.")
    size = path.stat().st_size
    if size > int(policy["max_body_bytes"]):
        raise ValueError("Body file exceeds the configured size limit.")
    audit.emit("security", "mail.security.body.checked", "success", size_bytes=size,
               sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    return path


def resolve_allowed_roots(policy: dict[str, Any]) -> list[Path]:
    roots = []
    for configured in policy["allowed_attachment_roots"]:
        candidate = Path(configured)
        roots.append((candidate if candidate.is_absolute() else ROOT / candidate).resolve())
    return roots


def validate_attachments(paths: list[str], policy: dict[str, Any], audit: Audit) -> list[Path]:
    roots = resolve_allowed_roots(policy)
    blocked_extensions = {value.lower() for value in policy["blocked_extensions"]}
    blocked_fragments = [value.lower() for value in policy["blocked_name_fragments"]]
    validated: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path).resolve(strict=True)
        if not path.is_file() or path.is_symlink():
            raise ValueError("Attachment must be a regular non-symlink file.")
        if not any(path == root or root in path.parents for root in roots):
            audit.emit("security", "mail.security.attachment_root.blocked", "blocked", severity="warning",
                       extension=path.suffix.lower())
            raise ValueError("Attachment is outside the allowed roots.")
        if path.suffix.lower() in blocked_extensions:
            raise ValueError("Attachment extension is blocked by policy.")
        if any(fragment in path.name.lower() for fragment in blocked_fragments):
            raise ValueError("Attachment filename matches a sensitive-name policy.")
        size = path.stat().st_size
        if size > int(policy["max_attachment_bytes"]):
            raise ValueError("Attachment exceeds the configured size limit; use a Drive/OneDrive link.")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        audit.emit("security", "mail.security.attachment.checked", "success",
                   extension=path.suffix.lower(), size_bytes=size, sha256=digest)
        validated.append(path)
    return validated


def build_draft(args: argparse.Namespace, audit: Audit, policy: dict[str, Any], *, reply_headers: dict[str, str] | None = None) -> None:
    provider = resolve_provider(args, audit)
    recipients = validate_recipients(args.to, policy, audit)
    attachments = validate_attachments(args.attach, policy, audit)
    body_path = validate_body_file(args.body_file, policy, audit)
    body = body_path.read_text(encoding="utf-8")
    message = EmailMessage()
    message["From"] = validate_address(args.from_address)
    message["To"] = ", ".join(recipients)
    if args.cc:
        message["Cc"] = ", ".join(validate_recipients(args.cc, policy, audit))
    message["Subject"] = args.subject
    if reply_headers:
        for name, value in reply_headers.items():
            if value:
                message[name] = value
    message.set_content(body)
    for path in attachments:
        message.add_attachment(path.read_bytes(), maintype="application", subtype="octet-stream", filename=path.name)

    draft_id = str(uuid.uuid4())
    token = secrets.token_urlsafe(18)
    draft_dir = STATE / "drafts"
    draft_dir.mkdir(parents=True, exist_ok=True)
    eml_path = draft_dir / f"{draft_id}.eml"
    manifest_path = draft_dir / f"{draft_id}.json"
    eml_path.write_bytes(message.as_bytes(policy=email_policy.SMTP))
    digest = hashlib.sha256(eml_path.read_bytes()).hexdigest()
    manifest = {
        "draft_id": draft_id,
        "created_at": utc_now(),
        "account": args.account,
        "provider": provider.name,
        "eml_sha256": digest,
        "confirmation_token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "recipient_hashes": [stable_hash(value) for value in recipients],
        "attachment_count": len(attachments),
        "status": "pending",
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    audit.emit("security", "mail.draft.created", "success", draft_id=draft_id,
               recipient_count=len(recipients), attachment_count=len(attachments), eml_sha256=digest)
    output({"draft_id": draft_id, "confirmation_token": token, "subject": args.subject,
            "recipient_count": len(recipients), "attachment_count": len(attachments),
            "eml_sha256": digest, "sent": False})


def check_send_rate(policy: dict[str, Any], audit: Audit) -> None:
    history_path = STATE / "security" / "send-history.json"
    history_path.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    history: list[float] = []
    if history_path.exists():
        history = json.loads(history_path.read_text(encoding="utf-8"))
    history = [value for value in history if now - value < 600]
    if len(history) >= int(policy["max_sends_per_10_minutes"]):
        audit.emit("security", "mail.security.send_rate.blocked", "blocked", severity="warning",
                   recent_send_count=len(history))
        raise ValueError("Send rate exceeds policy.")
    history.append(now)
    history_path.write_text(json.dumps(history), encoding="utf-8")


def command_status(_: argparse.Namespace, audit: Audit, __: dict[str, Any]) -> None:
    installed = {name: (BIN / f"{name}.exe").exists() for name in ("himalaya", "ortie")}
    output({"installed": installed, **account_status(ROOT),
            "credential_backend": "windows-credential-manager",
            "providers": ProviderRegistry.describe(), "sent": False})
    audit.emit("lifecycle", "mail.status.checked", "success", **installed)


def command_inbox(args: argparse.Namespace, audit: Audit, _: dict[str, Any]) -> None:
    size = min(max(args.limit, 1), 25)
    response = resolve_provider(args, audit).list_messages(args.mailbox, size)
    output(response.as_dict())


def command_search(args: argparse.Namespace, audit: Audit, _: dict[str, Any]) -> None:
    size = min(max(args.limit, 1), 25)
    response = resolve_provider(args, audit).search_messages(args.mailbox, args.query, size)
    output(response.as_dict())


def command_read(args: argparse.Namespace, audit: Audit, _: dict[str, Any]) -> None:
    response = resolve_provider(args, audit).read_message(args.mailbox, args.message_id)
    raw = json.dumps(response.as_dict(), separators=(",", ":"), ensure_ascii=False)
    print(bounded_provider_json(raw, min(max(args.max_body_chars, 256), 20000)))


def command_reply_draft(args: argparse.Namespace, audit: Audit, policy: dict[str, Any]) -> None:
    raw = resolve_provider(args, audit).read_message_raw(args.mailbox, args.message_id)
    original = BytesParser(policy=email_policy.default).parsebytes(raw.encode())
    reply_to = original.get("Reply-To") or original.get("From")
    recipients = [address for _, address in getaddresses([reply_to]) if address]
    if not recipients:
        raise ValueError("The source message has no usable reply address.")
    args.to = recipients
    if not args.subject:
        source_subject = str(original.get("Subject", ""))
        args.subject = source_subject if source_subject.lower().startswith("re:") else f"Re: {source_subject}"
    headers = {"In-Reply-To": str(original.get("Message-ID", "")),
               "References": str(original.get("References", original.get("Message-ID", "")))}
    build_draft(args, audit, policy, reply_headers=headers)


def command_upload(args: argparse.Namespace, audit: Audit, policy: dict[str, Any]) -> None:
    # Mental model: bind immutable draft -> claim once -> upload without send -> verify remotely.
    draft_id = str(uuid.UUID(args.draft_id))
    manifest_path = STATE / "drafts" / f"{draft_id}.json"
    eml_path = manifest_path.with_suffix(".eml")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    digest = hashlib.sha256(eml_path.read_bytes()).hexdigest()
    if not secrets.compare_digest(digest, manifest["eml_sha256"]):
        raise ValueError("Draft content changed; create a new policy-checked draft.")
    message = BytesParser(policy=email_policy.default).parsebytes(eml_path.read_bytes())
    recipients = [(name, address) for name, address in getaddresses(
        [str(message[key]) for key in ("To", "Cc", "Bcc") if message.get(key)]
    ) if address]
    validate_recipients([address for _, address in recipients], policy, audit)
    provider = resolve_provider(
        args, audit, account=manifest["account"], requested_provider=manifest.get("provider")
    )
    if provider.name != "gmail":
        raise ValueError("Draft upload is supported only for Gmail.")
    if manifest["status"] == "pending":
        manifest = upload_pending_draft(provider, eml_path, manifest_path, manifest, audit)
    elif manifest["status"] != "gmail_draft":
        raise ValueError("Upload outcome is locked or unconfirmed; inspect Gmail Drafts before retrying.")
    remote_id = manifest["gmail_draft_id"]
    remote = provider.get_draft(remote_id).data
    # users.drafts.get confirms draft membership; pinned CLI omits labelIds.
    if remote.get("id") != remote_id or not remote.get("message", {}).get("id"):
        raise ValueError("Gmail did not verify the uploaded draft; no new upload was attempted.")
    audit.emit("lifecycle", "mail.draft.upload.verified", "success", draft_id=draft_id,
               remote_draft_id=remote_id, eml_sha256=digest)
    output({"draft_id": draft_id, "gmail_draft_id": remote_id, "verified": True,
            "subject": str(message["Subject"]), "recipient_count": len(recipients),
            "attachment_count": len(list(message.iter_attachments())), "eml_sha256": digest,
            "sent": False})


def upload_pending_draft(provider, eml_path, manifest_path, manifest, audit):
    claim_path = eml_path.with_suffix(".sending")
    claim_draft(claim_path, manifest["draft_id"], audit)
    try:
        current = read_pending_manifest(manifest_path)
        write_manifest(manifest_path, {**current, "status": "upload_unconfirmed"})
    except BaseException:
        claim_path.unlink(missing_ok=True)
        raise
    try:
        remote_id = provider.upload_draft(eml_path).data.get("id")
        if not isinstance(remote_id, str) or not remote_id:
            raise ValueError("Gmail upload returned no draft ID; inspect Gmail Drafts before retrying.")
        uploaded = {**current, "status": "gmail_draft", "gmail_draft_id": remote_id,
                    "uploaded_at": utc_now()}
        write_manifest(manifest_path, uploaded)
    except BaseException:
        audit.emit("lifecycle", "mail.draft.upload.unconfirmed", "failure", severity="error",
                   draft_id=manifest["draft_id"])
        raise
    claim_path.unlink(missing_ok=True)
    return uploaded


def read_pending_manifest(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.exists():
        raise ValueError("Draft does not exist.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest["status"] != "pending":
        raise ValueError(
            f"Draft is not pending (status: {manifest['status']}). "
            "Check the Sent folder, then create a new draft if it was not delivered."
        )
    return manifest


def write_manifest(manifest_path: Path, manifest: dict[str, Any]) -> None:
    temp_path = manifest_path.with_suffix(manifest_path.suffix + ".tmp")
    temp_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    os.replace(temp_path, manifest_path)


def claim_draft(claim_path: Path, draft_id: str, audit: Audit) -> None:
    try:
        descriptor = os.open(claim_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError as exc:
        audit.emit("security", "mail.send.claim.blocked", "blocked", severity="warning", draft_id=draft_id)
        raise ValueError(
            "Draft send is already in progress or its outcome is unconfirmed. "
            "Check the Sent folder, then create a new draft if it was not delivered."
        ) from exc
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(utc_now())


def send_claimed_draft(provider: Any, eml_path: Path, manifest_path: Path, claim_path: Path,
                       manifest: dict[str, Any], audit: Audit) -> None:
    draft_id = manifest["draft_id"]
    try:
        write_manifest(manifest_path, {**manifest, "status": "sending", "sending_started_at": utc_now()})
    except BaseException:
        claim_path.unlink(missing_ok=True)
        raise
    try:
        provider.send_rfc822(eml_path)
    except ProviderCallFailed:
        write_manifest(manifest_path, {**manifest, "status": "pending", "last_failure_at": utc_now()})
        claim_path.unlink(missing_ok=True)
        audit.emit("security", "mail.send.failed_retryable", "failure", severity="error", draft_id=draft_id)
        raise
    except BaseException as exc:
        # Timeout, interrupt, or unexpected error: delivery is unknown, so the claim stays held.
        try:
            write_manifest(manifest_path, {**manifest, "status": "send_unconfirmed", "unconfirmed_at": utc_now()})
        except OSError:
            pass  # The manifest stays at "sending", which is locked as well; the send error is re-raised.
        audit.emit("security", "mail.send.unconfirmed", "failure", severity="error", draft_id=draft_id,
                   timed_out=isinstance(exc, ProviderCallTimeout), error_type=type(exc).__name__)
        raise


def archive_sent_draft(eml_path: Path, manifest_path: Path, claim_path: Path,
                       manifest: dict[str, Any], audit: Audit) -> bool:
    try:
        write_manifest(manifest_path, {**manifest, "status": "sent", "sent_at": utc_now()})
        sent_dir = STATE / "sent"
        sent_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(eml_path), sent_dir / eml_path.name)
        shutil.move(str(manifest_path), sent_dir / manifest_path.name)
        claim_path.unlink(missing_ok=True)
    except OSError as exc:
        # The message is already delivered; the held claim keeps the draft from being resent.
        audit.emit("security", "mail.send.archive.failed", "failure", severity="error",
                   draft_id=manifest["draft_id"], error_type=type(exc).__name__)
        return False
    return True


def command_send(args: argparse.Namespace, audit: Audit, policy: dict[str, Any]) -> None:
    draft_dir = STATE / "drafts"
    manifest_path = draft_dir / f"{args.draft_id}.json"
    eml_path = draft_dir / f"{args.draft_id}.eml"
    claim_path = draft_dir / f"{args.draft_id}.sending"
    # The manifest is read first so an already-sent draft reports its status, not a missing file.
    manifest = read_pending_manifest(manifest_path)
    if not eml_path.exists():
        raise ValueError("Draft does not exist.")
    if not secrets.compare_digest(manifest["confirmation_token_hash"], hashlib.sha256(args.confirm.encode()).hexdigest()):
        audit.emit("security", "mail.security.confirmation.blocked", "blocked", severity="warning",
                   draft_id=args.draft_id)
        raise ValueError("Confirmation token does not match this draft.")
    digest = hashlib.sha256(eml_path.read_bytes()).hexdigest()
    if not secrets.compare_digest(digest, manifest["eml_sha256"]):
        raise ValueError("Draft content changed after approval token issuance.")
    provider = resolve_provider(
        args,
        audit,
        account=manifest["account"],
        requested_provider=manifest.get("provider"),
    )
    claim_draft(claim_path, args.draft_id, audit)
    try:
        # Another process may have finished this draft between the first read and the claim.
        manifest = read_pending_manifest(manifest_path)
        check_send_rate(policy, audit)
    except BaseException:
        claim_path.unlink(missing_ok=True)
        raise
    audit.emit("security", "mail.send.authorized", "success", draft_id=args.draft_id, eml_sha256=digest)
    send_claimed_draft(provider, eml_path, manifest_path, claim_path, manifest, audit)
    archived = archive_sent_draft(eml_path, manifest_path, claim_path, manifest, audit)
    audit.emit("security", "mail.send.completed", "success", draft_id=args.draft_id, eml_sha256=digest,
               archived=archived)
    output({"draft_id": args.draft_id, "sent": True, "archived": archived, "eml_sha256": digest})


def command_download(args: argparse.Namespace, audit: Audit, policy: dict[str, Any]) -> None:
    destination = Path(args.destination).resolve()
    roots = resolve_allowed_roots(policy)
    if not any(destination == root or root in destination.parents for root in roots):
        raise ValueError("Download destination is outside the allowed attachment roots.")
    destination.mkdir(parents=True, exist_ok=True)
    response = resolve_provider(args, audit).download_attachments(
        args.mailbox,
        args.message_id,
        args.attachment_id,
        destination,
    )
    output(response.as_dict())


def add_common_account(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--account", required=True)
    parser.add_argument("--provider", choices=("gmail", "outlook", "outlook-imap"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mailctl", description="Policy-enforced provider mail manager")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")

    inbox = commands.add_parser("inbox")
    add_common_account(inbox)
    inbox.add_argument("--mailbox", default="inbox")
    inbox.add_argument("--limit", type=int, default=5)

    search = commands.add_parser("search")
    add_common_account(search)
    search.add_argument("query")
    search.add_argument("--mailbox", default="inbox")
    search.add_argument("--limit", type=int, default=5)

    read = commands.add_parser("read")
    add_common_account(read)
    read.add_argument("message_id")
    read.add_argument("--mailbox", default="inbox")
    read.add_argument("--max-body-chars", type=int, default=8000)

    draft = commands.add_parser("draft")
    add_common_account(draft)
    draft.add_argument("--from", dest="from_address", required=True)
    draft.add_argument("--to", action="append", required=True)
    draft.add_argument("--cc", action="append", default=[])
    draft.add_argument("--subject", required=True)
    draft.add_argument("--body-file", required=True)
    draft.add_argument("--attach", action="append", default=[])

    reply = commands.add_parser("reply-draft")
    add_common_account(reply)
    reply.add_argument("message_id")
    reply.add_argument("--mailbox", default="inbox")
    reply.add_argument("--from", dest="from_address", required=True)
    reply.add_argument("--subject")
    reply.add_argument("--body-file", required=True)
    reply.add_argument("--attach", action="append", default=[])
    reply.set_defaults(to=[], cc=[])

    upload = commands.add_parser("upload-draft")
    upload.add_argument("draft_id")

    send = commands.add_parser("send-draft")
    send.add_argument("draft_id")
    send.add_argument("--confirm", required=True)

    download = commands.add_parser("download-attachment")
    add_common_account(download)
    download.add_argument("message_id")
    download.add_argument("attachment_id", nargs="+")
    download.add_argument("--mailbox", default="inbox")
    download.add_argument("--destination", default=str(ROOT / "attachments"))
    return parser


def main() -> int:
    # JSON output carries mail text; the Windows console default (cp1252) cannot encode it.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    correlation_id = str(uuid.uuid4())
    policy = load_policy()
    audit = Audit(correlation_id, policy)
    args = build_parser().parse_args()
    handlers = {
        "status": command_status,
        "inbox": command_inbox,
        "search": command_search,
        "read": command_read,
        "draft": build_draft,
        "reply-draft": command_reply_draft,
        "upload-draft": command_upload,
        "send-draft": command_send,
        "download-attachment": command_download,
    }
    audit.emit("lifecycle", "mail.command.started", "success", command=args.command)
    try:
        handlers[args.command](args, audit, policy)
        audit.emit("lifecycle", "mail.command.completed", "success", command=args.command)
        return 0
    except Exception as exc:  # noqa: BLE001 -- CLI boundary records every command failure.
        safe_error = redact(str(exc))
        audit.emit("lifecycle", "mail.command.failed", "failure", severity="error",
                   command=args.command, error=safe_error)
        output({"error": safe_error, "correlation_id": correlation_id, "sent": False})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
