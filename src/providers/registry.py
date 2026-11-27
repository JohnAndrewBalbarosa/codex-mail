from __future__ import annotations

from typing import Any

from .base import AuditSink, MailProvider, ProviderTransport
from .gmail import GmailProvider
from .outlook import OutlookProvider
from .outlook_imap import OutlookImapProvider


class ProviderRegistry:
    _ALIASES = {
        "gmail": "gmail",
        "google": "gmail",
        "outlook": "outlook",
        "microsoft": "outlook",
        "msgraph": "outlook",
        "outlook-imap": "outlook-imap",
        "imap": "outlook-imap",
    }

    def __init__(self, transport: ProviderTransport, audit: AuditSink) -> None:
        self.transport = transport
        self.audit = audit

    def resolve(self, account: str, requested_provider: str | None = None) -> MailProvider:
        candidate = (requested_provider or account).strip().lower()
        provider_name = self._ALIASES.get(candidate)
        if provider_name is None:
            raise ValueError(
                "Provider cannot be inferred from the account alias; "
                "pass --provider gmail, outlook or outlook-imap."
            )
        provider: MailProvider
        if provider_name == "gmail":
            provider = GmailProvider(account, self.transport, self.audit)
        elif provider_name == "outlook-imap":
            provider = OutlookImapProvider(account, self.transport, self.audit)
        else:
            provider = OutlookProvider(account, self.transport, self.audit)
        provider.validate_account()
        self.audit.emit(
            "lifecycle",
            "mail.provider.resolved",
            "success",
            provider=provider.name,
        )
        return provider

    @staticmethod
    def describe() -> dict[str, Any]:
        return {
            "gmail": GmailProvider.capabilities.as_dict(),
            "outlook": OutlookProvider.capabilities.as_dict(),
            "outlook-imap": OutlookImapProvider.capabilities.as_dict(),
        }
