"""Browser/loopback adapter for Ortie's documented OAuth handoff API."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit


def authorize_account(
    root: Path,
    provider: str,
    audit,
    timeout_seconds: float = 600,
    *,
    account: str | None = None,
    browser_profile: Path | None = None,
) -> None:
    # Mental model: bind first, request a PKCE grant, open Google, verify its callback, resume.
    account = account or provider
    with HTTPServer(("127.0.0.1", 0), CallbackHandler) as server:
        server.timeout = 1
        redirect_uri = f"http://localhost:{server.server_port}/"
        flow = request_grant(root, account)
        authorization_uri = browser_authorization_uri(flow, provider, redirect_uri)
        server.expected_state = flow["state"]
        server.callback_path = None
        server.audit = audit
        link_path = root / ".state/auth" / f"{account}-signin-url.txt"
        link_path.parent.mkdir(parents=True, exist_ok=True)
        # Only the public sign-in link persists; verifier, code and token stay out of files/logs.
        link_path.write_text(authorization_uri, encoding="utf-8")
        print(
            "Buksan ang Google sign-in link kung walang kusang bumukas na browser:",
            flush=True,
        )
        print(authorization_uri, flush=True)
        audit.emit(
            "lifecycle", "mail.oauth.browser.requested", "success", provider=provider
        )
        opened = open_authorization_browser(authorization_uri, browser_profile)
        if not opened:
            audit.emit(
                "lifecycle",
                "mail.oauth.browser.manual_link",
                "success",
                provider=provider,
            )
        deadline = time.monotonic() + timeout_seconds
        try:
            wait_for_callback(server, deadline)
            resume_grant(root, account, flow, redirect_uri, server.callback_path)
            audit.emit(
                "lifecycle",
                "mail.oauth.callback.completed",
                "success",
                provider=provider,
            )
        finally:
            link_path.unlink(missing_ok=True)


def open_authorization_browser(uri: str, profile: Path | None) -> bool:
    if profile is None:
        return webbrowser.open(uri)
    candidates = [
        Path(os.environ.get("PROGRAMFILES", "C:/Program Files")),
        Path(os.environ.get("PROGRAMFILES(X86)", "C:/Program Files (x86)")),
        Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))),
    ]
    chrome = next(
        (
            base / "Google/Chrome/Application/chrome.exe"
            for base in candidates
            if (base / "Google/Chrome/Application/chrome.exe").is_file()
        ),
        None,
    )
    if chrome is None:
        raise OSError("Chrome unavailable; no fallback to the personal browser.")
    subprocess.Popen(
        [str(chrome), f"--user-data-dir={profile.resolve()}", "--new-tab", uri],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return True


def request_grant(root: Path, provider: str) -> dict:
    result = run_ortie(root, provider, ["auth", "get"])
    try:
        flow = json.loads(result.stdout)
    except ValueError as exc:
        raise ValueError("Ortie returned an invalid authorization handoff.") from exc
    if not isinstance(flow, dict) or not all(
        isinstance(flow.get(key), str) and flow[key]
        for key in ("authorization_uri", "state", "pkce_code_verifier")
    ):
        raise ValueError("Ortie authorization handoff is missing state or PKCE.")
    return flow


def run_ortie(
    root: Path, provider: str, args: list[str]
) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [
            str(root / ".tools/bin/ortie.exe"),
            "--config",
            ".state/config/ortie/config.toml",
            "--account",
            provider,
            "--log-level",
            "error",
            "--json",
            *args,
        ],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if result.returncode:
        # Do not relay stdout/stderr: providers may echo grant material or token JSON.
        # Only fixed-shape provider error codes are extracted for diagnosis.
        raise AuthorizationError(
            f"Ortie authorization step failed (exit {result.returncode}).",
            safe_error_codes((result.stdout or "") + "\n" + (result.stderr or "")),
        )
    return result


class AuthorizationError(RuntimeError):
    """Authorization failure carrying only allowlisted, non-secret error codes."""

    def __init__(self, message: str, codes: list[str] | None = None) -> None:
        super().__init__(message)
        self.codes = codes or []


OAUTH_ERROR_CODES = frozenset(
    {
        "access_denied",
        "consent_required",
        "interaction_required",
        "invalid_client",
        "invalid_grant",
        "invalid_request",
        "invalid_scope",
        "login_required",
        "server_error",
        "temporarily_unavailable",
        "unauthorized_client",
        "unsupported_response_type",
    }
)


def safe_error_codes(text: str) -> list[str]:
    """Return AADSTS numbers and standard OAuth error names found in text, nothing else."""
    codes = re.findall(r"\bAADSTS\d{5,6}\b", text)
    codes += [word for word in re.findall(r"\b[a-z_]{5,40}\b", text) if word in OAUTH_ERROR_CODES]
    return list(dict.fromkeys(codes))[:5]


def browser_authorization_uri(flow: dict, provider: str, redirect_uri: str) -> str:
    parsed = urlsplit(flow["authorization_uri"])
    host = "accounts.google.com" if provider == "gmail" else "login.microsoftonline.com"
    if (
        parsed.scheme != "https"
        or parsed.hostname != host
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Authorization endpoint does not match the selected provider.")
    query = parse_qs(parsed.query, keep_blank_values=True)
    if query.get("state") != [flow["state"]] or query.get("code_challenge_method") != [
        "S256"
    ]:
        raise ValueError(
            "Authorization link does not contain the expected state and PKCE method."
        )
    query["redirect_uri"] = [redirect_uri]
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(query, doseq=True), "")
    )


def wait_for_callback(server: HTTPServer, deadline: float) -> None:
    while server.callback_path is None:
        if time.monotonic() >= deadline:
            raise TimeoutError("Google sign-in timed out; retry authorization.")
        server.handle_request()


def resume_grant(
    root: Path, provider: str, flow: dict, redirect_uri: str, callback_path: str
) -> None:
    query = parse_qs(urlsplit(callback_path).query)
    if "error" in query:
        details = " ".join(query.get("error", []) + query.get("error_description", []))
        raise AuthorizationError(
            "Sign-in was declined or returned an authorization error.",
            safe_error_codes(details),
        )
    run_ortie(
        root,
        provider,
        [
            "auth",
            "resume",
            redirect_uri.rstrip("/") + callback_path,
            "--state",
            flow["state"],
            "--pkce",
            flow["pkce_code_verifier"],
            "--redirect-uri",
            redirect_uri,
        ],
    )


def valid_callback(path: str, expected_state: str) -> bool:
    parsed = urlsplit(path)
    query = parse_qs(parsed.query, keep_blank_values=True)
    state = query.get("state", [])
    code = query.get("code", [])
    error = query.get("error", [])
    return bool(
        not parsed.scheme
        and not parsed.netloc
        and parsed.path == "/"
        and len(state) == 1
        and secrets.compare_digest(state[0].encode(), expected_state.encode())
        and (
            (len(code) == 1 and bool(code[0]) and not error)
            or (len(error) == 1 and bool(error[0]) and not code)
        )
    )


class CallbackHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        self.request.settimeout(5)
        super().setup()

    def do_GET(self) -> None:
        if not valid_callback(self.path, self.server.expected_state):
            self.server.audit.emit(
                "security", "mail.oauth.callback.rejected", "blocked"
            )
            self.send_error(400, "Invalid authorization callback")
            return
        self.server.callback_path = self.path
        body = b"Sign-in received. Codex Mail is finishing the connection; you can close this tab."
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        # HTTP paths carry the authorization code; structured events above replace access logs.
        return
