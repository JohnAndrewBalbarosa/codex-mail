from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

from src import oauth_authorization as oauth
from tests.provider_fakes import AuditStub


def synthetic_flow():
    query = urlencode(
        {
            "state": "synthetic-state",
            "code_challenge_method": "S256",
            "code_challenge": "synthetic-challenge",
            "client_id": "synthetic-client",
            "redirect_uri": "http://localhost",
            "response_type": "code",
        }
    )
    return {
        "authorization_uri": "https://accounts.google.com/o/oauth2/v2/auth?" + query,
        "state": "synthetic-state",
        "pkce_code_verifier": "synthetic-verifier",
    }


class OAuthAuthorizationTests(unittest.TestCase):
    def test_callback_requires_exact_state_and_one_code(self):
        self.assertTrue(
            oauth.valid_callback("/?state=expected&code=synthetic", "expected")
        )
        for path in (
            "/?state=wrong&code=x",
            "/?state=expected",
            "/favicon.ico",
            "/?state=expected&code=x&code=y",
            "/?state=expected&code=x&error=denied",
            "/?state=%E2%98%83&code=x",
            "https://attacker.example/?state=expected&code=x",
        ):
            with self.subTest(path=path):
                self.assertFalse(oauth.valid_callback(path, "expected"))

    def test_link_keeps_pkce_and_uses_bound_loopback_port(self):
        uri = oauth.browser_authorization_uri(
            synthetic_flow(), "gmail", "http://localhost:43210/"
        )
        query = parse_qs(urlsplit(uri).query)
        self.assertEqual(query["redirect_uri"], ["http://localhost:43210/"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertNotIn("synthetic-verifier", uri)

    def test_wrong_provider_endpoint_is_rejected(self):
        flow = synthetic_flow()
        flow["authorization_uri"] = flow["authorization_uri"].replace(
            "accounts.google.com", "attacker.example"
        )
        with self.assertRaises(ValueError):
            oauth.browser_authorization_uri(flow, "gmail", "http://localhost:43210/")

    def test_provider_errors_do_not_relay_sensitive_process_output(self):
        result = subprocess.CompletedProcess(
            [], 1, stdout="private-token", stderr="private-verifier"
        )
        with (
            mock.patch.object(oauth.subprocess, "run", return_value=result),
            self.assertRaises(RuntimeError) as error,
        ):
            oauth.run_ortie(Path.cwd(), "gmail", ["auth", "get"])
        self.assertNotIn("private", str(error.exception))

    def test_real_loopback_handoff_resumes_without_printing_grant_secrets(self):
        audit = AuditStub()
        requests = []
        threads = []
        errors = []

        def open_browser(uri):
            query = parse_qs(urlsplit(uri).query)
            redirect = query["redirect_uri"][0]
            callback = (
                redirect
                + "?"
                + urlencode({"state": query["state"][0], "code": "synthetic-code"})
            )

            def callback_request():
                try:
                    with urlopen(callback, timeout=5) as response:
                        self.assertEqual(response.status, 200)
                except (OSError, AssertionError) as error:
                    errors.append(error)

            thread = threading.Thread(target=callback_request)
            thread.start()
            threads.append(thread)
            return True

        def run_process(command, **kwargs):
            requests.append(command)
            payload = (
                json.dumps(synthetic_flow())
                if command[-1] == "get"
                else '{"access_token":"private-token"}'
            )
            return subprocess.CompletedProcess(command, 0, stdout=payload, stderr="")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = io.StringIO()
            with (
                mock.patch.object(oauth.webbrowser, "open", side_effect=open_browser),
                mock.patch.object(oauth.subprocess, "run", side_effect=run_process),
                contextlib.redirect_stdout(output),
            ):
                oauth.authorize_account(root, "gmail", audit, timeout_seconds=5)
            for thread in threads:
                thread.join(timeout=5)
            self.assertFalse(errors)
            self.assertFalse((root / ".state/auth/gmail-signin-url.txt").exists())
        resume = requests[-1]
        self.assertEqual(
            resume[resume.index("--config") + 1], ".state/config/ortie/config.toml"
        )
        self.assertIn("resume", resume)
        self.assertIn("--pkce", resume)
        self.assertIn("--state", resume)
        for secret in ("synthetic-code", "synthetic-verifier", "private-token"):
            self.assertNotIn(secret, output.getvalue())
            self.assertNotIn(secret, json.dumps(audit.events))


class SafeErrorCodeTests(unittest.TestCase):
    def test_extracts_only_allowlisted_codes(self):
        text = (
            "AADSTS65001: The user or administrator has not consented. "
            "error=consent_required token=eyJsecret refresh_token=hidden user@example.com"
        )
        codes = oauth.safe_error_codes(text)
        self.assertEqual(codes, ["AADSTS65001", "consent_required"])

    def test_callback_error_carries_codes_without_description_text(self):
        callback = "/?" + urlencode(
            {
                "error": "access_denied",
                "error_description": "AADSTS90094: Need admin approval for user@example.com",
                "state": "synthetic-state",
            }
        )
        with self.assertRaises(oauth.AuthorizationError) as caught:
            oauth.resume_grant(Path("."), "outlook", {}, "http://localhost:1/", callback)
        self.assertEqual(caught.exception.codes, ["AADSTS90094", "access_denied"])
        self.assertNotIn("user@example.com", str(caught.exception))
