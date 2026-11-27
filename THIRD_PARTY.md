# Third-party components

| Component | Version | License | Source | Middleware role | Windows release SHA-256 |
|---|---:|---|---|---|---|
| Himalaya | 2.1.0 | MIT OR Apache-2.0 | https://github.com/pimalaya/himalaya | Gmail REST and Microsoft Graph transport | `dd2682bf61baabd52c1dfead872e09156862b9b3ea076595a1f7f9559c8d4435` (archive) |
| Ortie | 2.2.0 | MIT OR Apache-2.0 | https://github.com/pimalaya/ortie | OAuth, PKCE, refresh, and credential-store broker | `37992f2d6792dd2378acaa6df368a9f168359b58d7d8aca0ac05e5cdd28ebca7` (archive) |

Versions and hashes are pinned in `scripts/install-tools.ps1`. Updates require an explicit version and digest review.

Gmail's default public Thunderbird desktop OAuth client and verified scope follow the [Ortie v2.2.0 Google recipe](https://github.com/pimalaya/ortie/blob/v2.2.0/README.md#google). These are public application identifiers, not user credentials. Own client secrets and issued tokens remain in Windows Credential Manager. Native storage uses Python's standard-library `ctypes` and the documented [CredWriteW API](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credwritew); no new runtime package is required.
