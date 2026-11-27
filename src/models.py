from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal


ProviderName = Literal["gmail", "outlook", "outlook-imap"]


@dataclass(frozen=True)
class ProviderCapabilities:
    provider: ProviderName
    native_api: str
    mailbox_model: str
    supports_search: bool = True
    supports_drafts: bool = True
    supports_attachments: bool = True
    supports_send: bool = True

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProviderResponse:
    provider: ProviderName
    account: str
    operation: str
    data: Any

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "account": self.account,
            "operation": self.operation,
            "data": self.data,
        }
