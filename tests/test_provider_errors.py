from __future__ import annotations

import json
import subprocess
import unittest

from src.mailctl import redact
from src.providers.himalaya_transport import provider_error_message


class ProviderErrorTests(unittest.TestCase):
    def test_json_stdout_error_is_bounded_and_redacted(self):
        result = subprocess.CompletedProcess(
            [],
            1,
            stderr="",
            stdout=json.dumps(
                {
                    "error": "Gmail API failure for user@example.com Bearer private-token",
                    "body": "private-message-content",
                    "backtrace": "private-trace",
                }
            ),
        )
        message = redact(provider_error_message(result))
        self.assertIn("Gmail API failure", message)
        for secret in (
            "user@example.com",
            "private-token",
            "private-message-content",
            "private-trace",
        ):
            self.assertNotIn(secret, message)

    def test_failure_output_without_explicit_error_never_relays_mail_data(self):
        for stdout in (
            '{"body":"private-content"}',
            "private-content",
            '["private-content"]',
        ):
            result = subprocess.CompletedProcess([], 1, stdout=stdout, stderr="")
            self.assertEqual(provider_error_message(result), "")
