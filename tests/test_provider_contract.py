from __future__ import annotations

import unittest

from src.providers.base import ProviderProtocolError
from src.providers.registry import ProviderRegistry
from tests.provider_fakes import AuditStub, TransportStub


class ProviderContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = AuditStub()
        self.transport = TransportStub()
        self.registry = ProviderRegistry(self.transport, self.audit)

    def test_unknown_account_requires_explicit_provider(self):
        with self.assertRaisesRegex(ValueError, "pass --provider"):
            self.registry.resolve("work")

    def test_explicit_provider_supports_custom_account_alias(self):
        provider = self.registry.resolve("work", "gmail")
        self.assertEqual(provider.name, "gmail")
        self.assertEqual(provider.account, "work")

    def test_response_envelope_is_normalized(self):
        provider = self.registry.resolve("gmail")
        response = provider.list_messages("inbox", 5).as_dict()
        self.assertEqual(response["provider"], "gmail")
        self.assertEqual(response["account"], "gmail")
        self.assertEqual(response["operation"], "messages.list")
        self.assertEqual(response["data"], {"messages": []})

    def test_invalid_provider_json_is_an_explicit_failure(self):
        self.transport.response = "not-json"
        provider = self.registry.resolve("gmail")
        with self.assertRaises(ProviderProtocolError):
            provider.read_message("inbox", "message-id")
        events = [event for _, event, _, _ in self.audit.events]
        self.assertIn("mail.provider.response.invalid", events)


if __name__ == "__main__":
    unittest.main()
