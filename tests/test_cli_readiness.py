"""Run the real CLI in an isolated workspace without mailbox access."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CliReadinessTests(unittest.TestCase):
    def test_status_draft_and_rejected_confirmation_in_real_cli(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(
                project / "src",
                root / "src",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
            (root / "config").mkdir()
            shutil.copy2(project / "config/policy.json", root / "config/policy.json")
            body = root / "body.txt"
            body.write_text("Synthetic readiness test; no delivery.", encoding="utf-8")

            def run_cli(*args):
                return subprocess.run(
                    [sys.executable, str(root / "src/mailctl.py"), *args],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )

            status = run_cli("status")
            self.assertEqual(status.returncode, 0, status.stderr[-512:])
            self.assertFalse(json.loads(status.stdout)["himalaya_configured"])
            draft = run_cli(
                "draft",
                "--account",
                "gmail",
                "--from",
                "sender@example.com",
                "--to",
                "recipient@example.com",
                "--subject",
                "Readiness test",
                "--body-file",
                str(body),
            )
            self.assertEqual(draft.returncode, 0, draft.stderr[-512:])
            result = json.loads(draft.stdout)
            self.assertFalse(result["sent"])
            eml = root / ".state/drafts" / (result["draft_id"] + ".eml")
            self.assertEqual(
                hashlib.sha256(eml.read_bytes()).hexdigest(), result["eml_sha256"]
            )
            rejected = run_cli(
                "send-draft", result["draft_id"], "--confirm", "incorrect-confirmation"
            )
            self.assertEqual(rejected.returncode, 1)
            self.assertFalse(json.loads(rejected.stdout)["sent"])
            self.assertTrue(eml.exists())
            manifest = json.loads(eml.with_suffix(".json").read_text())
            self.assertEqual(manifest["status"], "pending")
            self.assertEqual(manifest["provider"], "gmail")
