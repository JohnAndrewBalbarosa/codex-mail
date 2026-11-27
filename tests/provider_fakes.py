from __future__ import annotations

from pathlib import Path
from typing import Any


class AuditStub:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, str, dict[str, Any]]] = []

    def emit(self, stream: str, event: str, outcome: str, **fields: Any) -> None:
        self.events.append((stream, event, outcome, fields))


class TransportStub:
    def __init__(self, response: str = '{"messages":[]}') -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def call(
        self,
        args: list[str],
        audit: AuditStub,
        *,
        provider: str,
        operation: str,
        sensitive_output: bool = False,
    ) -> str:
        self.calls.append(
            {
                "args": args,
                "provider": provider,
                "operation": operation,
                "sensitive_output": sensitive_output,
            }
        )
        return self.response


class SendProviderStub:
    name = "outlook"

    def __init__(self) -> None:
        self.error: BaseException | None = None
        self.attempts = 0
        self.sent: list[Path] = []

    def send_rfc822(self, eml_path: Path) -> None:
        self.attempts += 1
        if self.error is not None:
            raise self.error
        self.sent.append(eml_path)
