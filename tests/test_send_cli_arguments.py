from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.providers.himalaya_transport import HimalayaTransport, message_file_arguments
from tests.provider_fakes import AuditStub


class SendCliArgumentsTests(unittest.TestCase):
    def test_send_transport_delimits_message_file_for_native_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "himalaya.exe"
            executable.touch()
            path = str(root / "approved draft.eml")
            transport = HimalayaTransport(
                executable, root / "config.toml", root, dict, str
            )
            result = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            with mock.patch(
                "src.providers.himalaya_transport.subprocess.run", return_value=result
            ) as run:
                transport.call(
                    ["--account", "gmail", "message", "send", path],
                    AuditStub(),
                    provider="gmail",
                    operation="messages.send",
                )
            self.assertEqual(
                run.call_args.args[0][-4:], ["message", "send", "--", path]
            )

    def test_delimiter_is_idempotent_and_read_arguments_are_unchanged(self):
        send = ["message", "send", "--", "draft.eml"]
        read = ["message", "read", "--raw", "message-id"]
        self.assertEqual(message_file_arguments(send, "messages.send"), send)
        self.assertEqual(message_file_arguments(read, "messages.read_raw"), read)
