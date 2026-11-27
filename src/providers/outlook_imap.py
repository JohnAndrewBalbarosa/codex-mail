from __future__ import annotations

try:
    from models import ProviderCapabilities
except ModuleNotFoundError:
    from src.models import ProviderCapabilities

from .base import MailProvider


class OutlookImapProvider(MailProvider):
    """Microsoft 365 mailbox over IMAP/SMTP with XOAUTH2.

    For tenants that require admin approval for Graph clients but allow the public
    Thunderbird application (IMAP.AccessAsUser.All and SMTP.Send scopes).
    """

    name = "outlook-imap"
    backend = "imap"
    send_backend = "smtp"
    capabilities = ProviderCapabilities(
        provider="outlook-imap",
        native_api="IMAP4rev1 + SMTP (XOAUTH2)",
        mailbox_model="imapFolders",
    )

    def validate_account(self) -> None:
        if not self.account.strip():
            raise ValueError("Outlook IMAP account alias cannot be empty.")
