from __future__ import annotations

import unittest
from pathlib import Path

from src.providers.outlook_imap import OutlookImapProvider
from src.providers.registry import ProviderRegistry
from tests.provider_fakes import AuditStub, TransportStub


class OutlookImapProviderTests(unittest.TestCase):
    def test_reads_pin_imap_backend(self):
        transport = TransportStub('{"envelopes": []}')
        provider = OutlookImapProvider("school", transport, AuditStub())
        response = provider.list_messages("INBOX", 1)
        call = transport.calls[0]
        self.assertEqual(call["args"][:4], ["--account", "school", "--backend", "imap"])
        self.assertEqual(call["provider"], "outlook-imap")
        self.assertEqual(response.provider, "outlook-imap")

    def test_send_pins_smtp_backend(self):
        transport = TransportStub("")
        provider = OutlookImapProvider("school", transport, AuditStub())
        provider.send_rfc822(Path("draft.eml"))
        call = transport.calls[0]
        self.assertEqual(call["args"][2:4], ["--backend", "smtp"])
        self.assertEqual(call["args"][-3:], ["message", "send", "draft.eml"])

    def test_registry_resolves_explicit_provider_for_custom_alias(self):
        registry = ProviderRegistry(TransportStub(""), AuditStub())
        provider = registry.resolve("school", "outlook-imap")
        self.assertIsInstance(provider, OutlookImapProvider)
        self.assertIn("outlook-imap", ProviderRegistry.describe())


if __name__ == "__main__":
    unittest.main()
