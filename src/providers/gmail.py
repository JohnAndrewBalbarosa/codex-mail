from __future__ import annotations

import re
from pathlib import Path

try:
    from models import ProviderCapabilities
except ModuleNotFoundError:
    from src.models import ProviderCapabilities

from .base import MailProvider, native_search_query


class GmailProvider(MailProvider):
    name = "gmail"
    backend = "gmail"
    capabilities = ProviderCapabilities(
        provider="gmail",
        native_api="Gmail REST API",
        mailbox_model="labels",
    )

    def validate_account(self) -> None:
        if not self.account.strip():
            raise ValueError("Gmail account alias cannot be empty.")

    def upload_draft(self, eml_path: Path):
        raw = self._call(
            "drafts.create",
            ["gmail", "drafts", "create", "--json", "--", str(eml_path)],
            sensitive_output=True,
        )
        response = self._structured("drafts.create", raw)
        # Himalaya 2.1.0 wraps a text confirmation; newer releases return an id.
        if isinstance(response.data, dict) and not response.data.get("id"):
            for value in response.data.values():
                match = re.fullmatch(r"Gmail draft `([^`]+)` successfully created", value) if isinstance(value, str) else None
                if match:
                    response.data["id"] = match.group(1)
                    break
        return response

    def get_draft(self, draft_id: str):
        raw = self._call(
            "drafts.get",
            ["gmail", "drafts", "get", "--format", "minimal", "--json", draft_id],
            sensitive_output=True,
        )
        return self._structured("drafts.get", raw)

    def search_messages(self, mailbox: str, query: str, limit: int):
        labels = {
            "inbox": "INBOX",
            "sent": "SENT",
            "drafts": "DRAFT",
            "trash": "TRASH",
            "spam": "SPAM",
        }
        label = labels.get(mailbox.lower(), mailbox)
        args = [
            "gmail",
            "messages",
            "list",
            "--label",
            label,
            "--max-results",
            str(limit),
            "--query",
            native_search_query(query),
            "--json",
        ]
        if label in ("SPAM", "TRASH"):
            args.append("--include-spam-trash")
        raw = self._call("messages.search", args, sensitive_output=True)
        return self._structured("messages.search", raw)
