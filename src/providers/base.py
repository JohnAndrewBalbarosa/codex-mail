from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Protocol

try:
    from models import ProviderCapabilities, ProviderName, ProviderResponse
except ModuleNotFoundError:  # Imported as src.providers during tests.
    from src.models import ProviderCapabilities, ProviderName, ProviderResponse


class AuditSink(Protocol):
    def emit(self, stream: str, event: str, outcome: str, **fields: Any) -> None: ...


class ProviderTransport(Protocol):
    def call(
        self,
        args: list[str],
        audit: AuditSink,
        *,
        provider: ProviderName,
        operation: str,
        sensitive_output: bool = False,
    ) -> str: ...


class ProviderProtocolError(RuntimeError):
    """The provider process returned an invalid structured response."""


class ProviderCallFailed(RuntimeError):
    """The provider process reported a failure; the operation did not complete."""


class ProviderCallTimeout(RuntimeError):
    """The provider process did not finish in time; the operation outcome is unknown."""


class MailProvider(ABC):
    name: ProviderName
    capabilities: ProviderCapabilities
    # Himalaya backend pinned for reads; sending may pin a separate outgoing backend.
    backend: str
    send_backend: str | None = None

    def __init__(self, account: str, transport: ProviderTransport, audit: AuditSink) -> None:
        self.account = account
        self.transport = transport
        self.audit = audit

    @abstractmethod
    def validate_account(self) -> None:
        """Validate provider-specific account constraints without network access."""

    def _account_args(self, operation: str = "") -> list[str]:
        backend = self.backend
        if operation == "messages.send" and self.send_backend:
            backend = self.send_backend
        return ["--account", self.account, "--backend", backend]

    def _call(
        self,
        operation: str,
        args: list[str],
        *,
        sensitive_output: bool = False,
    ) -> str:
        self.validate_account()
        return self.transport.call(
            [*self._account_args(operation), *args],
            self.audit,
            provider=self.name,
            operation=operation,
            sensitive_output=sensitive_output,
        )

    def _structured(self, operation: str, raw: str) -> ProviderResponse:
        try:
            data = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError as exc:
            self.audit.emit(
                "lifecycle",
                "mail.provider.response.invalid",
                "failure",
                severity="error",
                provider=self.name,
                provider_operation=operation,
            )
            raise ProviderProtocolError(
                f"{self.name} returned invalid JSON for {operation}."
            ) from exc
        return ProviderResponse(self.name, self.account, operation, data)

    def list_messages(self, mailbox: str, limit: int) -> ProviderResponse:
        raw = self._call(
            "messages.list",
            ["envelope", "list", "--mailbox", mailbox, "--page-size", str(limit), "--json"],
            sensitive_output=True,
        )
        return self._structured("messages.list", raw)

    def search_messages(self, mailbox: str, query: str, limit: int) -> ProviderResponse:
        raw = self._call(
            "messages.search",
            [
                "envelope",
                "search",
                "--mailbox",
                mailbox,
                "--page-size",
                str(limit),
                "--json",
                query,
            ],
            sensitive_output=True,
        )
        return self._structured("messages.search", raw)

    def read_message(self, mailbox: str, message_id: str) -> ProviderResponse:
        raw = self._call(
            "messages.read",
            ["message", "read", "--mailbox", mailbox, "--json", message_id],
            sensitive_output=True,
        )
        return self._structured("messages.read", raw)

    def read_message_raw(self, mailbox: str, message_id: str) -> str:
        return self._call(
            "messages.read_raw",
            ["message", "read", "--mailbox", mailbox, "--raw", message_id],
            sensitive_output=True,
        )

    def send_rfc822(self, eml_path: Path) -> None:
        self._call(
            "messages.send",
            ["message", "send", str(eml_path)],
            sensitive_output=True,
        )

    def download_attachments(
        self,
        mailbox: str,
        message_id: str,
        attachment_ids: list[str],
        destination: Path,
    ) -> ProviderResponse:
        raw = self._call(
            "attachments.download",
            [
                "attachment",
                "download",
                "--mailbox",
                mailbox,
                "--dir",
                str(destination),
                message_id,
                *attachment_ids,
            ],
            sensitive_output=True,
        )
        data: Any
        try:
            data = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError:
            data = {"result": raw.strip()}
        return ProviderResponse(self.name, self.account, "attachments.download", data)


def native_search_query(query: str) -> str:
    """Keep the documented simple shared field syntax; otherwise use native query syntax."""
    legacy = re.fullmatch(r"(subject|from|to)\s+(.+)", query.strip(), flags=re.IGNORECASE)
    if legacy:
        field, value = legacy.groups()
        return f"{field.lower()}:{value}"
    return query
