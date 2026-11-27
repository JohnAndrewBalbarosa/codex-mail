import argparse
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.provider_fakes import AuditStub, SendProviderStub


MODULE_PATH = Path(__file__).resolve().parents[1] / "src" / "mailctl.py"
SPEC = importlib.util.spec_from_file_location("mailctl", MODULE_PATH)
MAILCTL = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(MAILCTL)


class MailCtlTests(unittest.TestCase):
    def test_redacts_secrets_and_addresses(self):
        value = "Bearer abc.def token, user@example.com, refresh_token=hidden"
        redacted = MAILCTL.redact(value)
        self.assertNotIn("abc.def", redacted)
        self.assertNotIn("user@example.com", redacted)
        self.assertNotIn("hidden", redacted)

    def test_policy_is_valid_and_bounded(self):
        policy = MAILCTL.load_policy()
        self.assertLessEqual(policy["max_recipients"], 10)
        self.assertLessEqual(policy["max_sends_per_10_minutes"], 5)
        self.assertLessEqual(policy["log_max_bytes"], 1024 * 1024)
        self.assertLessEqual(policy["max_body_bytes"], 1024 * 1024)

    def test_address_header_injection_is_rejected(self):
        with self.assertRaises(ValueError):
            MAILCTL.validate_address("ok@example.com\r\nBcc: attacker@example.com")

    def test_installer_versions_are_pinned(self):
        text = (MODULE_PATH.parents[1] / "scripts" / "install-tools.ps1").read_text(encoding="utf-8")
        self.assertIn("Version = '2.1.0'", text)
        self.assertIn("Version = '2.2.0'", text)
        self.assertEqual(text.count("Sha256 = '"), 2)

    def test_body_file_must_be_project_local(self):
        class AuditStub:
            def emit(self, *args, **kwargs):
                pass

        with tempfile.NamedTemporaryFile() as handle:
            with self.assertRaises(ValueError):
                MAILCTL.validate_body_file(handle.name, MAILCTL.load_policy(), AuditStub())

    def test_provider_body_is_bounded_without_breaking_json(self):
        bounded = MAILCTL.bounded_provider_json('{"body":"abcdefghij","id":"1"}', 4)
        parsed = __import__("json").loads(bounded)
        self.assertEqual(parsed["body"], "abcd...[TRUNCATED]")
        self.assertEqual(parsed["id"], "1")

    def test_draft_manifest_binds_resolved_provider(self):
        class AuditStub:
            def emit(self, *args, **kwargs):
                pass

        root = MODULE_PATH.parents[1]
        original_state = MAILCTL.STATE
        with tempfile.TemporaryDirectory(dir=root) as temp_dir:
            temp = Path(temp_dir)
            body = temp / "body.txt"
            body.write_text("Provider-bound draft", encoding="utf-8")
            MAILCTL.STATE = temp / ".state"
            args = __import__("argparse").Namespace(
                account="work",
                provider="outlook",
                from_address="sender@example.com",
                to=["recipient@example.com"],
                cc=[],
                subject="Provider test",
                body_file=str(body),
                attach=[],
            )
            try:
                with __import__("contextlib").redirect_stdout(__import__("io").StringIO()):
                    MAILCTL.build_draft(args, AuditStub(), MAILCTL.load_policy())
                manifest_path = next((MAILCTL.STATE / "drafts").glob("*.json"))
                manifest = __import__("json").loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["provider"], "outlook")
                self.assertEqual(manifest["account"], "work")
            finally:
                MAILCTL.STATE = original_state


class MailCtlSendTests(unittest.TestCase):
    def setUp(self) -> None:
        root = MODULE_PATH.parents[1]
        self.temp_dir = tempfile.TemporaryDirectory(dir=root)
        self.addCleanup(self.temp_dir.cleanup)
        temp = Path(self.temp_dir.name)
        state_patch = mock.patch.object(MAILCTL, "STATE", temp / ".state")
        state_patch.start()
        self.addCleanup(state_patch.stop)

        self.audit = AuditStub()
        self.policy = MAILCTL.load_policy()
        self.provider = SendProviderStub()
        provider_patch = mock.patch.object(
            MAILCTL, "resolve_provider", lambda *args, **kwargs: self.provider
        )
        provider_patch.start()
        self.addCleanup(provider_patch.stop)

        body = temp / "body.txt"
        body.write_text("Send workflow draft", encoding="utf-8")
        draft_args = argparse.Namespace(
            account="work",
            provider="outlook",
            from_address="sender@example.com",
            to=["recipient@example.com"],
            cc=[],
            subject="Send test",
            body_file=str(body),
            attach=[],
        )
        created = self.run_quietly(MAILCTL.build_draft, draft_args)
        self.draft_id = created["draft_id"]
        self.send_args = argparse.Namespace(
            draft_id=self.draft_id, confirm=created["confirmation_token"]
        )
        self.draft_dir = MAILCTL.STATE / "drafts"
        self.manifest_path = self.draft_dir / f"{self.draft_id}.json"
        self.claim_path = self.draft_dir / f"{self.draft_id}.sending"

    def run_quietly(self, handler, args):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            handler(args, self.audit, self.policy)
        return json.loads(buffer.getvalue())

    def manifest_status(self) -> str:
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))["status"]

    def test_successful_send_archives_draft_and_releases_claim(self):
        result = self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertTrue(result["sent"])
        self.assertTrue(result["archived"])
        self.assertEqual(len(self.provider.sent), 1)
        archived = MAILCTL.STATE / "sent" / f"{self.draft_id}.json"
        self.assertEqual(json.loads(archived.read_text(encoding="utf-8"))["status"], "sent")
        self.assertFalse(self.claim_path.exists())

    def test_reported_provider_failure_returns_draft_to_pending(self):
        self.provider.error = MAILCTL.ProviderCallFailed("provider rejected the message")

        with self.assertRaises(MAILCTL.ProviderCallFailed):
            self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertEqual(self.manifest_status(), "pending")
        self.assertFalse(self.claim_path.exists())
        self.provider.error = None
        result = self.run_quietly(MAILCTL.command_send, self.send_args)
        self.assertTrue(result["sent"])
        self.assertEqual(len(self.provider.sent), 1)

    def test_provider_timeout_locks_draft_against_resend(self):
        self.provider.error = MAILCTL.ProviderCallTimeout("provider did not finish")

        with self.assertRaises(MAILCTL.ProviderCallTimeout):
            self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertEqual(self.manifest_status(), "send_unconfirmed")
        self.provider.error = None
        with self.assertRaisesRegex(ValueError, "not pending"):
            self.run_quietly(MAILCTL.command_send, self.send_args)
        self.assertEqual(self.provider.sent, [])

    def test_unexpected_send_error_locks_draft_against_resend(self):
        self.provider.error = RuntimeError("unexpected failure")

        with self.assertRaisesRegex(RuntimeError, "unexpected failure"):
            self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertEqual(self.manifest_status(), "send_unconfirmed")
        self.assertTrue(self.claim_path.exists())

    def test_existing_claim_blocks_send(self):
        self.claim_path.write_text("claimed elsewhere", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "already in progress"):
            self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertEqual(self.provider.attempts, 0)
        self.assertEqual(self.manifest_status(), "pending")
        self.assertFalse((MAILCTL.STATE / "security" / "send-history.json").exists())

    def test_rate_limit_block_releases_claim_and_keeps_draft_pending(self):
        blocked_policy = {**self.policy, "max_sends_per_10_minutes": 0}

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Send rate"):
                MAILCTL.command_send(self.send_args, self.audit, blocked_policy)

        self.assertEqual(self.provider.attempts, 0)
        self.assertEqual(self.manifest_status(), "pending")
        self.assertFalse(self.claim_path.exists())

    def test_partial_archive_still_reports_draft_as_sent_on_retry(self):
        real_move = MAILCTL.shutil.move
        calls = []

        def move_first_only(source, destination):
            calls.append(source)
            if len(calls) > 1:
                raise OSError("file is locked")
            return real_move(source, destination)

        with mock.patch.object(MAILCTL.shutil, "move", side_effect=move_first_only):
            result = self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertTrue(result["sent"])
        self.assertFalse(result["archived"])
        with self.assertRaisesRegex(ValueError, "status: sent"):
            self.run_quietly(MAILCTL.command_send, self.send_args)
        self.assertEqual(self.provider.attempts, 1)

    def test_archive_failure_after_send_does_not_allow_resend(self):
        with mock.patch.object(MAILCTL.shutil, "move", side_effect=OSError("disk full")):
            result = self.run_quietly(MAILCTL.command_send, self.send_args)

        self.assertTrue(result["sent"])
        self.assertFalse(result["archived"])
        self.assertEqual(self.manifest_status(), "sent")
        with self.assertRaisesRegex(ValueError, "not pending"):
            self.run_quietly(MAILCTL.command_send, self.send_args)
        self.assertEqual(self.provider.attempts, 1)


if __name__ == "__main__":
    unittest.main()
