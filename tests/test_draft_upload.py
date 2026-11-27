from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from src import mailctl
from src.providers.gmail import GmailProvider
from tests.provider_fakes import AuditStub, TransportStub


class DraftUploadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        state = Path(self.temp.name)
        patch = mock.patch.object(mailctl, "STATE", state)
        patch.start()
        self.addCleanup(patch.stop)
        self.draft_id = str(uuid.uuid4())
        self.path = state / "drafts" / f"{self.draft_id}.eml"
        self.path.parent.mkdir()
        self.path.write_bytes(b"To: hr@example.com\r\nSubject: Test\r\n\r\nReview only")
        self.manifest = {
            "draft_id": self.draft_id,
            "status": "pending",
            "provider": "gmail",
            "account": "gmail",
            "eml_sha256": hashlib.sha256(self.path.read_bytes()).hexdigest(),
        }
        self.path.with_suffix(".json").write_text(json.dumps(self.manifest))
        self.provider = mock.Mock(name="gmail_provider")
        self.provider.name = "gmail"
        self.provider.upload_draft.return_value = SimpleNamespace(
            data={"id": "remote-1"}
        )
        self.provider.get_draft.return_value = SimpleNamespace(
            data={"id": "remote-1", "message": {"id": "message-1"}}
        )
        patch = mock.patch.object(
            mailctl, "resolve_provider", return_value=self.provider
        )
        patch.start()
        self.addCleanup(patch.stop)
        self.audit = AuditStub()

    def upload(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            mailctl.command_upload(
                argparse.Namespace(draft_id=self.draft_id),
                self.audit,
                mailctl.load_policy(),
            )
        return json.loads(output.getvalue())

    def test_upload_verifies_once_and_cannot_send_locally(self):
        result = self.upload()
        self.assertTrue(result["verified"])
        self.assertFalse(result["sent"])
        self.assertEqual(result["recipient_count"], 1)
        self.upload()
        self.provider.upload_draft.assert_called_once_with(self.path)
        self.provider.send_rfc822.assert_not_called()
        with self.assertRaises(ValueError):
            mailctl.read_pending_manifest(self.path.with_suffix(".json"))

    def test_tampered_content_and_invalid_uuid_never_upload(self):
        self.path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "content changed"):
            self.upload()
        self.draft_id = "../outside"
        with self.assertRaises(ValueError):
            self.upload()
        self.provider.upload_draft.assert_not_called()

    def test_timeout_stays_locked_without_duplicate_retry(self):
        self.provider.upload_draft.side_effect = mailctl.ProviderCallTimeout("timeout")
        with self.assertRaises(mailctl.ProviderCallTimeout):
            self.upload()
        with self.assertRaisesRegex(ValueError, "unconfirmed"):
            self.upload()
        self.assertEqual(self.provider.upload_draft.call_count, 1)
        self.assertTrue(self.path.with_suffix(".sending").exists())

    def test_remote_verification_failure_does_not_reupload(self):
        self.provider.get_draft.side_effect = mailctl.ProviderCallFailed("read failed")
        with self.assertRaises(mailctl.ProviderCallFailed):
            self.upload()
        self.provider.get_draft.side_effect = None
        self.upload()
        self.assertEqual(self.provider.upload_draft.call_count, 1)

    def test_concurrent_claim_prevents_upload(self):
        self.path.with_suffix(".sending").touch()
        with self.assertRaisesRegex(ValueError, "in progress"):
            self.upload()
        self.provider.upload_draft.assert_not_called()

    def test_native_provider_uses_create_not_send(self):
        transport = TransportStub('{"id":"remote-1"}')
        provider = GmailProvider("gmail", transport, self.audit)
        provider.upload_draft(self.path)
        provider.get_draft("remote-1")
        self.assertEqual(transport.calls[0]["operation"], "drafts.create")
        self.assertEqual(transport.calls[0]["args"][-2:], ["--", str(self.path)])
        self.assertNotIn("send", transport.calls[0]["args"])
        self.assertIn("minimal", transport.calls[1]["args"])

    def test_pinned_cli_confirmation_exposes_remote_id(self):
        transport = TransportStub(
            '{"message":"Gmail draft `remote-1` successfully created"}'
        )
        provider = GmailProvider("gmail", transport, self.audit)
        self.assertEqual(provider.upload_draft(self.path).data["id"], "remote-1")
