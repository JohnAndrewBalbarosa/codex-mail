from __future__ import annotations

import unittest

from src.providers.gmail import GmailProvider
from tests.provider_fakes import AuditStub, TransportStub


class GmailProviderTests(unittest.TestCase):
    def test_uses_gmail_identity_and_shared_himalaya_contract(self):
        transport = TransportStub()
        provider = GmailProvider("personal", transport, AuditStub())
        provider.search_messages("inbox", "subject report", 4)
        call = transport.calls[0]
        self.assertEqual(call["provider"], "gmail")
        self.assertEqual(call["operation"], "messages.search")
        self.assertEqual(call["args"][:2], ["--account", "personal"])
        self.assertIn("--json", call["args"])

    def test_exposes_gmail_specific_capabilities(self):
        self.assertEqual(GmailProvider.capabilities.native_api, "Gmail REST API")
        self.assertEqual(GmailProvider.capabilities.mailbox_model, "labels")


if __name__ == "__main__":
    unittest.main()
