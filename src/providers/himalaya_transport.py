from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Callable

try:
    from models import ProviderName
except ModuleNotFoundError:
    from src.models import ProviderName

from .base import AuditSink, ProviderCallFailed, ProviderCallTimeout

PROVIDER_CALL_TIMEOUT_SECONDS = 120


class HimalayaTransport:
    def __init__(
        self,
        executable: Path,
        config: Path,
        root: Path,
        environment: Callable[[], dict[str, str]],
        redact: Callable[[str], str],
        timeout_seconds: float = PROVIDER_CALL_TIMEOUT_SECONDS,
    ) -> None:
        self.executable = executable
        self.config = config
        self.root = root
        self.environment = environment
        self.redact = redact
        self.timeout_seconds = timeout_seconds

    def call(
        self,
        args: list[str],
        audit: AuditSink,
        *,
        provider: ProviderName,
        operation: str,
        sensitive_output: bool = False,
    ) -> str:
        if not self.executable.exists():
            raise ProviderCallFailed("Himalaya is not installed; run scripts/install-tools.ps1.")
        command = [
            str(self.executable),
            "--config",
            str(self.config.relative_to(self.root)),
            "--log-level",
            "error",
            *message_file_arguments(args, operation),
        ]
        started = time.monotonic()
        try:
            result = subprocess.run(
                command,
                cwd=self.root,
                env=self.environment(),
                text=True,
                # Himalaya writes UTF-8; the Windows default code page (cp1252) fails on
                # emoji/CJK and leaves stdout as None.
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            audit.emit(
                "lifecycle",
                "mail.provider.call.timeout",
                "failure",
                severity="error",
                provider=provider,
                provider_operation=operation,
                duration_ms=round((time.monotonic() - started) * 1000),
                timeout_seconds=self.timeout_seconds,
            )
            raise ProviderCallTimeout(
                f"Himalaya did not finish {operation} within {self.timeout_seconds} seconds."
            ) from exc
        duration_ms = round((time.monotonic() - started) * 1000)
        if result.returncode:
            safe_error = self.redact(provider_error_message(result))
            audit.emit(
                "lifecycle",
                "mail.provider.call.failed",
                "failure",
                severity="error",
                provider=provider,
                provider_operation=operation,
                exit_code=result.returncode,
                duration_ms=duration_ms,
                error=safe_error,
            )
            raise ProviderCallFailed(safe_error or f"Himalaya exited with {result.returncode}.")
        audit.emit(
            "lifecycle",
            "mail.provider.call.completed",
            "success",
            provider=provider,
            provider_operation=operation,
            duration_ms=duration_ms,
            output_class="sensitive" if sensitive_output else "metadata",
        )
        return result.stdout


def message_file_arguments(args: list[str], operation: str) -> list[str]:
    if operation != "messages.send" or "--" in args:
        return args
    return [*args[:-1], "--", args[-1]]


def provider_error_message(result: subprocess.CompletedProcess) -> str:
    if result.stderr.strip():
        return result.stderr[-512:]
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        return ""
    error = payload.get("error") if isinstance(payload, dict) else None
    return error[-512:] if isinstance(error, str) else ""
