from __future__ import annotations

import unittest
from pathlib import Path

from src.providers.outlook import OutlookProvider
from tests.provider_fakes import AuditStub, TransportStub


class OutlookProviderTests(unittest.TestCase):
    def test_uses_outlook_identity_when_sending(self):
        transport = TransportStub("")
        provider = OutlookProvider("office", transport, AuditStub())
        provider.send_rfc822(Path("draft.eml"))
        call = transport.calls[0]
        self.assertEqual(call["provider"], "outlook")
        self.assertEqual(call["operation"], "messages.send")
        self.assertEqual(call["args"][-3:], ["message", "send", "draft.eml"])

    def test_exposes_graph_specific_capabilities(self):
        self.assertEqual(OutlookProvider.capabilities.native_api, "Microsoft Graph v1.0")
        self.assertEqual(OutlookProvider.capabilities.mailbox_model, "mailFolders")


if __name__ == "__main__":
    unittest.main()
