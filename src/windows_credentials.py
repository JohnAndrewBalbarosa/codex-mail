"""Ortie storage adapter using the current user's Windows Credential Manager.

Secrets arrive on stdin and leave on stdout only for Ortie subprocess pipes.
No shell arguments or logs contain token values.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import sys
from ctypes import wintypes
from pathlib import Path

MAX_CREDENTIAL_BYTES = 2560  # Windows CRED_MAX_CREDENTIAL_BLOB_SIZE per entry.
# Microsoft Entra access + refresh tokens exceed one entry, so larger payloads are
# split across numbered part entries behind a small manifest at the main target.
MAX_PAYLOAD_BYTES = 65536
CHUNK_MARKER = "codex_mail_chunked"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=("read", "write", "delete", "client-secret")
    )
    parser.add_argument("--account", type=validate_account_alias, required=True)
    parser.add_argument("--client", action="store_true")
    args = parser.parse_args()
    target = credential_target(args.account, client=args.client)
    try:
        store = WindowsCredentials()
        if args.operation == "write":
            payload = sys.stdin.buffer.read(MAX_PAYLOAD_BYTES + 1)
            validate_payload(payload)
            store.write(target, payload)
        elif args.operation == "delete":
            store.delete(target)
        else:
            payload = store.read(target)
            if args.operation == "client-secret":
                payload = json.loads(payload)["client_secret"].encode("utf-8")
            sys.stdout.buffer.write(payload)
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        print(
            "Windows credential operation failed; no secret values were logged.",
            file=sys.stderr,
        )
        return 1


def credential_target(
    account: str, *, client: bool = False, root: Path | None = None
) -> str:
    validate_account_alias(account)
    project = (root or Path(__file__).resolve().parents[1]).resolve()
    identity = hashlib.sha256(str(project).lower().encode()).hexdigest()[:16]
    return f"CodexMail:{identity}:{account}:{'client' if client else 'token'}"


def validate_account_alias(account: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", account):
        raise ValueError(
            "Account alias must be 1-64 lowercase letters, digits, _ or -."
        )
    return account


def validate_payload(payload: bytes) -> None:
    if not payload or len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Credential payload must contain 1 to {MAX_PAYLOAD_BYTES} bytes.")
    document = json.loads(payload)
    if not isinstance(document, dict):
        raise TypeError("Credential payload must be a JSON object.")
    if CHUNK_MARKER in document:
        raise ValueError("Credential payload uses a reserved key.")


def part_target(target: str, index: int) -> str:
    return f"{target}:part{index}"


class Credential(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class WindowsCredentials:
    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("Windows Credential Manager requires Windows.")
        self.api = ctypes.WinDLL("advapi32", use_last_error=True)
        self.api.CredReadW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(Credential)),
        ]
        self.api.CredReadW.restype = wintypes.BOOL
        self.api.CredWriteW.argtypes = [ctypes.POINTER(Credential), wintypes.DWORD]
        self.api.CredWriteW.restype = wintypes.BOOL
        self.api.CredDeleteW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        self.api.CredDeleteW.restype = wintypes.BOOL
        self.api.CredFree.argtypes = [ctypes.c_void_p]
        self.api.CredFree.restype = None

    def read(self, target: str) -> bytes:
        blob = self._read_entry(target)
        parts = self._chunk_count(blob)
        if parts is None:
            return blob
        manifest = json.loads(blob)
        payload = b"".join(self._read_entry(part_target(target, i)) for i in range(parts))
        if hashlib.sha256(payload).hexdigest() != manifest.get("sha256"):
            raise ValueError("Chunked credential is incomplete or inconsistent.")
        return payload

    def write(self, target: str, payload: bytes) -> None:
        validate_payload(payload)
        previous = self._existing_chunk_count(target)
        if len(payload) <= MAX_CREDENTIAL_BYTES:
            self._write_entry(target, payload)
            self._delete_parts(target, 0, previous)
            return
        chunks = [
            payload[i : i + MAX_CREDENTIAL_BYTES]
            for i in range(0, len(payload), MAX_CREDENTIAL_BYTES)
        ]
        # Parts first, manifest last: a reader never sees a manifest without its parts.
        for index, chunk in enumerate(chunks):
            self._write_entry(part_target(target, index), chunk)
        manifest = {
            CHUNK_MARKER: len(chunks),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        self._write_entry(target, json.dumps(manifest).encode("utf-8"))
        self._delete_parts(target, len(chunks), previous)

    def delete(self, target: str) -> None:
        previous = self._existing_chunk_count(target)
        self._delete_entry(target)
        self._delete_parts(target, 0, previous)

    def _chunk_count(self, blob: bytes) -> int | None:
        try:
            document = json.loads(blob)
        except ValueError:
            return None
        count = document.get(CHUNK_MARKER) if isinstance(document, dict) else None
        if count is None:
            return None
        if not isinstance(count, int) or not 0 < count <= MAX_PAYLOAD_BYTES // MAX_CREDENTIAL_BYTES + 1:
            raise ValueError("Chunked credential manifest is invalid.")
        return count

    def _existing_chunk_count(self, target: str) -> int:
        try:
            return self._chunk_count(self._read_entry(target)) or 0
        except (OSError, ValueError):
            return 0

    def _delete_parts(self, target: str, start: int, stop: int) -> None:
        for index in range(start, stop):
            self._delete_entry(part_target(target, index))

    def _read_entry(self, target: str) -> bytes:
        pointer = ctypes.POINTER(Credential)()
        if not self.api.CredReadW(target, 1, 0, ctypes.byref(pointer)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            value = pointer.contents
            return ctypes.string_at(value.CredentialBlob, value.CredentialBlobSize)
        finally:
            self.api.CredFree(pointer)

    def _write_entry(self, target: str, blob_bytes: bytes) -> None:
        if not blob_bytes or len(blob_bytes) > MAX_CREDENTIAL_BYTES:
            raise ValueError("Credential entry exceeds the Windows blob limit.")
        blob = (ctypes.c_ubyte * len(blob_bytes)).from_buffer_copy(blob_bytes)
        credential = Credential(
            Type=1,
            TargetName=target,
            CredentialBlobSize=len(blob_bytes),
            CredentialBlob=blob,
            Persist=2,
            UserName="codex-mail",
        )
        if not self.api.CredWriteW(ctypes.byref(credential), 0):
            raise ctypes.WinError(ctypes.get_last_error())

    def _delete_entry(self, target: str) -> None:
        if not self.api.CredDeleteW(target, 1, 0):
            error = ctypes.get_last_error()
            if (
                error != 1168
            ):  # ERROR_NOT_FOUND; deleting an absent entry is idempotent.
                raise ctypes.WinError(error)


if __name__ == "__main__":
    raise SystemExit(main())
