from __future__ import annotations

try:
    from models import ProviderCapabilities
except ModuleNotFoundError:
    from src.models import ProviderCapabilities

from .base import MailProvider, native_search_query


class OutlookProvider(MailProvider):
    name = "outlook"
    backend = "msgraph"
    capabilities = ProviderCapabilities(
        provider="outlook",
        native_api="Microsoft Graph v1.0",
        mailbox_model="mailFolders",
    )

    def validate_account(self) -> None:
        if not self.account.strip():
            raise ValueError("Outlook account alias cannot be empty.")

    def search_messages(self, mailbox: str, query: str, limit: int):
        raw = self._call(
            "messages.search",
            [
                "msgraph",
                "message",
                "list",
                "--folder",
                mailbox,
                "--top",
                str(limit),
                "--search",
                native_search_query(query),
                "--json",
            ],
            sensitive_output=True,
        )
        return self._structured("messages.search", raw)
