from __future__ import annotations

import json
import unittest

from src.mailctl import bounded_provider_json
from src.providers.base import native_search_query
from src.providers.gmail import GmailProvider
from src.providers.outlook import OutlookProvider
from tests.provider_fakes import AuditStub, TransportStub


class NativeSearchTests(unittest.TestCase):
    def test_gmail_search_uses_native_query_and_system_label(self):
        transport = TransportStub('{"messages":[]}')
        response = GmailProvider("gmail", transport, AuditStub()).search_messages(
            "inbox", "subject report", 4
        )
        args = transport.calls[0]["args"]
        self.assertEqual(args[4:7], ["gmail", "messages", "list"])
        self.assertEqual(args[args.index("--label") + 1], "INBOX")
        self.assertEqual(args[args.index("--query") + 1], "subject:report")
        self.assertEqual(args[args.index("--max-results") + 1], "4")
        self.assertEqual(response.operation, "messages.search")

    def test_outlook_search_uses_graph_search(self):
        transport = TransportStub('{"value":[]}')
        OutlookProvider("outlook", transport, AuditStub()).search_messages(
            "inbox", "subject:report", 3
        )
        args = transport.calls[0]["args"]
        self.assertEqual(args[4:7], ["msgraph", "message", "list"])
        self.assertEqual(args[args.index("--search") + 1], "subject:report")
        self.assertEqual(args[args.index("--top") + 1], "3")

    def test_spam_search_explicitly_includes_spam(self):
        transport = TransportStub('{"messages":[]}')
        GmailProvider("gmail", transport, AuditStub()).search_messages(
            "spam", "report", 1
        )
        self.assertIn("--include-spam-trash", transport.calls[0]["args"])

    def test_native_queries_are_preserved(self):
        query = 'from:alice@example.com is:unread subject:"annual report"'
        self.assertEqual(native_search_query(query), query)

    def test_real_provider_body_fields_are_bounded(self):
        result = json.loads(
            bounded_provider_json(
                json.dumps(
                    {
                        "data": {
                            "text_body": "abcdefghij",
                            "html_body": "0123456789",
                            "attachments": [],
                        }
                    }
                ),
                4,
            )
        )
        self.assertEqual(result["data"]["text_body"], "abcd...[TRUNCATED]")
        self.assertEqual(result["data"]["html_body"], "0123...[TRUNCATED]")
