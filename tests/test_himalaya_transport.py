from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.providers.base import ProviderCallFailed, ProviderCallTimeout
from src.providers.himalaya_transport import HimalayaTransport
from tests.provider_fakes import AuditStub


class HimalayaTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.executable = self.root / "himalaya.exe"
        self.executable.write_bytes(b"")
        self.audit = AuditStub()

    def transport(self, executable: Path | None = None, timeout_seconds: float = 7) -> HimalayaTransport:
        return HimalayaTransport(
            executable=executable or self.executable,
            config=self.root / "config.toml",
            root=self.root,
            environment=dict,
            redact=lambda value: value,
            timeout_seconds=timeout_seconds,
        )

    def call(self, transport: HimalayaTransport) -> str:
        return transport.call(
            ["message", "send", "draft.eml"],
            self.audit,
            provider="gmail",
            operation="messages.send",
        )

    def audit_events(self) -> list[str]:
        return [event for _, event, _, _ in self.audit.events]

    def test_provider_call_is_bounded_by_timeout(self):
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
        with mock.patch("src.providers.himalaya_transport.subprocess.run", return_value=completed) as run:
            output = self.call(self.transport(timeout_seconds=7))

        self.assertEqual(output, "ok")
        self.assertEqual(run.call_args.kwargs["timeout"], 7)
        self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
        self.assertEqual(run.call_args.kwargs["errors"], "replace")

    def test_timeout_is_reported_as_unknown_outcome(self):
        expired = subprocess.TimeoutExpired(cmd="himalaya", timeout=7)
        with mock.patch("src.providers.himalaya_transport.subprocess.run", side_effect=expired):
            with self.assertRaises(ProviderCallTimeout):
                self.call(self.transport())

        self.assertIn("mail.provider.call.timeout", self.audit_events())

    def test_non_zero_exit_is_reported_as_failed_call(self):
        failed = subprocess.CompletedProcess(args=[], returncode=2, stdout="", stderr="rejected")
        with mock.patch("src.providers.himalaya_transport.subprocess.run", return_value=failed):
            with self.assertRaisesRegex(ProviderCallFailed, "rejected"):
                self.call(self.transport())

        self.assertIn("mail.provider.call.failed", self.audit_events())

    def test_missing_executable_is_reported_as_failed_call(self):
        with self.assertRaises(ProviderCallFailed):
            self.call(self.transport(executable=self.root / "missing.exe"))


if __name__ == "__main__":
    unittest.main()
