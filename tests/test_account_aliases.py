"""Second-account configuration, credential and browser isolation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import account_setup
from src import oauth_authorization as oauth
from src.account_status import account_status
from src.windows_credentials import credential_target, validate_account_alias
from tests import test_oauth_authorization as oauth_tests
from tests.test_account_setup import CredentialStub


class AccountAliasTests(unittest.TestCase):
    def test_second_gmail_preserves_original_account(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = CredentialStub()
            account_setup.configure_account(root, "gmail", store)
            credentials = dict(store.values)
            paths = [
                root / f".state/config/{tool}/config.toml"
                for tool in ("ortie", "himalaya")
            ]
            originals = [
                account_setup.read_config(p)["accounts"]["gmail"] for p in paths
            ]
            alias = "gmail-personal"
            account_setup.configure_account(root, "gmail", store, account=alias)
            for path, original in zip(paths, originals):
                accounts = account_setup.read_config(path)["accounts"]
                self.assertEqual(accounts["gmail"], original)
                self.assertIn(alias, accounts)
            for target, value in credentials.items():
                self.assertEqual(store.values[target], value)
            self.assertIn(
                credential_target(alias, client=True, root=root), store.values
            )
            config = account_setup.read_config(paths[0])["accounts"][alias]
            for operation in ("read", "write"):
                self.assertEqual(config["storage"][operation]["command"][-1], alias)
            self.assertIn(alias, config["client-secret"]["command"])
            token = account_setup.read_config(paths[1])["accounts"][alias]["gmail"][
                "auth"
            ]["token"]["command"]
            self.assertEqual(token[token.index("--account") + 1], alias)
            with mock.patch(
                "src.account_status.WindowsCredentials", return_value=store
            ):
                status = account_status(root)
            added = next(row for row in status["accounts"] if row["account"] == alias)
            self.assertEqual(added["provider"], "gmail")
            self.assertEqual(added["authorization"], "missing")
            self.assertFalse(added["live_verified"])
            with self.assertRaisesRegex(ValueError, "already exists"):
                account_setup.configure_account(root, "gmail", store, account=alias)
            account_setup.verify_account_provider(root, alias, "gmail")
            with self.assertRaises(ValueError):
                account_setup.verify_account_provider(root, alias, "outlook")

    def test_invalid_aliases_are_rejected(self):
        for alias in ("../gmail", "gmail.foo", 'gmail"]', "", "a" * 65, "UPPER"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                validate_account_alias(alias)

    def test_credential_targets_are_distinct(self):
        self.assertNotEqual(
            credential_target("gmail"), credential_target("gmail-personal")
        )

    def test_explicit_profile_never_falls_back(self):
        with (
            mock.patch.object(Path, "is_file", return_value=False),
            mock.patch.object(oauth.webbrowser, "open") as personal,
            self.assertRaises(OSError),
        ):
            oauth.open_authorization_browser(
                "https://accounts.google.com/", Path("isolated")
            )
        personal.assert_not_called()

    def test_chrome_uses_explicit_profile_without_shell(self):
        with (
            mock.patch.object(Path, "is_file", return_value=True),
            mock.patch.object(oauth.subprocess, "Popen") as launch,
            mock.patch.object(oauth.webbrowser, "open") as personal,
        ):
            profile = Path("isolated").resolve()
            self.assertTrue(
                oauth.open_authorization_browser(
                    "https://accounts.google.com/", profile
                )
            )
        self.assertIn(f"--user-data-dir={profile}", launch.call_args.args[0])
        self.assertNotIn("shell", launch.call_args.kwargs)
        personal.assert_not_called()

    def test_alias_survives_real_loopback_handoff(self):
        original = oauth.authorize_account
        original_run = oauth.run_ortie

        def authorize_alias(root, provider, audit, timeout_seconds):
            return original(
                root, provider, audit, timeout_seconds, account="gmail-personal"
            )

        def assert_alias(root, account, args):
            self.assertEqual(account, "gmail-personal")
            return original_run(root, account, args)

        with (
            mock.patch.object(oauth, "authorize_account", side_effect=authorize_alias),
            mock.patch.object(oauth, "run_ortie", side_effect=assert_alias),
        ):
            oauth_tests.OAuthAuthorizationTests(
                "test_real_loopback_handoff_resumes_without_printing_grant_secrets"
            ).test_real_loopback_handoff_resumes_without_printing_grant_secrets()
