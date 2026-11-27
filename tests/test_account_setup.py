from __future__ import annotations

import json
import os
import tempfile
import tomllib
import unittest
import uuid
from pathlib import Path
from unittest import mock

from src import account_setup
from src.account_status import account_status
from src.providers.gmail import GmailProvider
from src.providers.outlook import OutlookProvider
from src.windows_credentials import (
    WindowsCredentials,
    credential_target,
    validate_payload,
)
from tests.provider_fakes import AuditStub, TransportStub


class CredentialStub:
    def __init__(self):
        self.values = {}

    def read(self, target):
        if target not in self.values:
            error = OSError("Credential not found")
            error.winerror = 1168
            raise error
        return self.values[target]

    def write(self, target, payload):
        validate_payload(payload)
        self.values[target] = payload

    def delete(self, target):
        self.values.pop(target, None)


class AccountSetupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = CredentialStub()

    def test_gmail_config_has_native_backend_and_no_plaintext_client_secret(self):
        account_setup.configure_account(self.root, "gmail", self.store)
        ortie_path = self.root / ".state/config/ortie/config.toml"
        ortie = account_setup.read_config(ortie_path)["accounts"]["gmail"]
        transport = account_setup.read_config(
            self.root / ".state/config/himalaya/config.toml"
        )
        self.assertIn("gmail", transport["accounts"]["gmail"])
        self.assertEqual(ortie["pkce"], "s256")
        self.assertEqual(ortie["extras"]["access_type"], "offline")
        self.assertIn(
            "--auto-refresh",
            transport["accounts"]["gmail"]["gmail"]["auth"]["token"]["command"],
        )
        self.assertNotIn(
            account_setup.THUNDERBIRD_CLIENT["client_secret"], ortie_path.read_text()
        )
        self.assertEqual(
            ortie["storage"]["write"]["command"][-2:], ["--account", "gmail"]
        )

    def test_duplicate_setup_preserves_config_and_credentials(self):
        account_setup.configure_account(self.root, "gmail", self.store)
        previous = dict(self.store.values)
        path = self.root / ".state/config/ortie/config.toml"
        original = path.read_bytes()
        with self.assertRaisesRegex(ValueError, "already exists"):
            account_setup.configure_account(self.root, "gmail", self.store)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(self.store.values, previous)

    def test_gmail_mailbox_aliases_use_native_system_label_ids(self):
        _, fragment = account_setup.account_fragments(self.root, "gmail", "client")
        aliases = tomllib.loads(fragment)["accounts"]["gmail"]["mailbox"]["alias"]
        self.assertEqual(aliases["inbox"], "INBOX")
        self.assertEqual(aliases["drafts"], "DRAFT")
        self.assertEqual(aliases["sent"], "SENT")

    def test_token_command_uses_project_relative_config_on_windows(self):
        _, fragment = account_setup.account_fragments(self.root, "gmail", "client")
        command = tomllib.loads(fragment)["accounts"]["gmail"]["gmail"]["auth"][
            "token"
        ]["command"]
        self.assertEqual(
            command[command.index("--config") + 1], ".state/config/ortie/config.toml"
        )

    def test_existing_unrelated_accounts_are_preserved_and_backed_up(self):
        path = self.root / ".state/config/ortie/config.toml"
        path.parent.mkdir(parents=True)
        original = '[accounts.other]\nclient-id = "other-app"\n'
        path.write_text(original)
        account_setup.configure_account(self.root, "gmail", self.store)
        self.assertEqual(
            account_setup.read_config(path)["accounts"]["other"]["client-id"],
            "other-app",
        )
        self.assertEqual(next(path.parent.glob("*.bak")).read_text(), original)

    def test_malformed_config_blocks_writes(self):
        path = self.root / ".state/config/ortie/config.toml"
        path.parent.mkdir(parents=True)
        path.write_text("[invalid")
        with self.assertRaises(tomllib.TOMLDecodeError):
            account_setup.configure_account(self.root, "gmail", self.store)
        self.assertFalse(self.store.values)
        self.assertFalse((self.root / ".state/config/himalaya/config.toml").exists())

    def test_config_failure_rolls_back_new_metadata_and_client_credential(self):
        real_write = account_setup.write_config
        calls = 0

        def fail_second_write(path, text):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("Simulated disk failure")
            real_write(path, text)

        with (
            mock.patch.object(
                account_setup, "write_config", side_effect=fail_second_write
            ),
            self.assertRaises(OSError),
        ):
            account_setup.configure_account(self.root, "gmail", self.store)
        self.assertFalse(self.store.values)
        self.assertFalse((self.root / ".state/config/ortie/config.toml").exists())

    def test_status_reports_config_without_claiming_live_verification(self):
        account_setup.configure_account(self.root, "gmail", self.store)
        with mock.patch(
            "src.account_status.WindowsCredentials", return_value=self.store
        ):
            status = account_status(self.root)
        gmail = status["accounts"][0]
        self.assertTrue(gmail["configuration_ready"])
        self.assertEqual(gmail["authorization"], "missing")
        self.assertFalse(gmail["live_verified"])

    def test_invalid_config_is_reported_without_disclosing_contents(self):
        path = self.root / ".state/config/ortie/config.toml"
        path.parent.mkdir(parents=True)
        path.write_text('secret = "sensitive')
        status = account_status(self.root)
        self.assertEqual(status["configuration_errors"], ["ortie_config_invalid"])
        self.assertNotIn("sensitive", json.dumps(status))

    def test_outlook_requires_registered_graph_client(self):
        with self.assertRaisesRegex(ValueError, "Microsoft Graph"):
            account_setup.configure_account(self.root, "outlook", self.store)
        self.assertFalse(self.store.values)

    def test_custom_client_secret_stays_out_of_config(self):
        client_path = self.root / "client.json"
        client_path.write_text(
            json.dumps(
                {
                    "installed": {
                        "client_id": "own-app",
                        "client_secret": "private-value",
                    }
                }
            )
        )
        account_setup.configure_account(self.root, "gmail", self.store, client_path)
        path = self.root / ".state/config/ortie/config.toml"
        self.assertNotIn("private-value", path.read_text())
        self.assertEqual(
            account_setup.read_config(path)["accounts"]["gmail"]["client-id"], "own-app"
        )

    def test_routing_pins_each_provider_backend(self):
        for provider_type, backend in (
            (GmailProvider, "gmail"),
            (OutlookProvider, "msgraph"),
        ):
            with self.subTest(backend=backend):
                transport = TransportStub()
                provider_type("account", transport, AuditStub()).list_messages(
                    "inbox", 1
                )
                self.assertEqual(
                    transport.calls[0]["args"][2:4], ["--backend", backend]
                )


class WindowsCredentialTests(unittest.TestCase):
    def test_invalid_or_oversize_payload_is_rejected(self):
        for payload, error_type in (
            (b"", ValueError),
            (b"[]", TypeError),
            (b"not-json", ValueError),
            (b"x" * 65537, ValueError),
            (b'{"codex_mail_chunked": 2}', ValueError),
        ):
            with self.subTest(length=len(payload)), self.assertRaises(error_type):
                validate_payload(payload)

    @unittest.skipUnless(os.name == "nt", "Requires the native Windows credential API")
    def test_native_credential_roundtrip_and_cleanup(self):
        store = WindowsCredentials()
        target = "CodexMail:readiness-test:" + uuid.uuid4().hex
        payload = b'{"access_token":"synthetic-test-value"}'
        try:
            store.write(target, payload)
            self.assertEqual(store.read(target), payload)
        finally:
            store.delete(target)
        with self.assertRaises(OSError):
            store.read(target)

    @unittest.skipUnless(os.name == "nt", "Requires the native Windows credential API")
    def test_native_chunked_roundtrip_shrink_and_cleanup(self):
        from src.windows_credentials import part_target

        store = WindowsCredentials()
        target = "CodexMail:readiness-test:" + uuid.uuid4().hex
        large = json.dumps({"access_token": "a" * 6000, "refresh_token": "r" * 2000}).encode()
        small = b'{"access_token":"synthetic-small"}'
        try:
            store.write(target, large)
            self.assertEqual(store.read(target), large)
            store.write(target, small)
            self.assertEqual(store.read(target), small)
            with self.assertRaises(OSError):
                store._read_entry(part_target(target, 0))
            store.write(target, large)
        finally:
            store.delete(target)
        for name in (target, part_target(target, 0), part_target(target, 3)):
            with self.assertRaises(OSError):
                store._read_entry(name)

    def test_credential_identity_is_project_scoped(self):
        self.assertNotEqual(
            credential_target("gmail", root=Path("one")),
            credential_target("gmail", root=Path("two")),
        )
