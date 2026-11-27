# Provider middleware architecture

## Purpose

`mailctl` is the policy and lifecycle boundary for Gmail and Outlook. Provider adapters normalize operations while pinned Himalaya and Ortie binaries implement vendor API transport and OAuth token brokering.

## Components

```text
mailctl CLI
  -> policy, immutable drafts, confirmation, audit
  -> ProviderRegistry
       -> GmailProvider   -> Himalaya Gmail REST backend
       -> OutlookProvider -> Himalaya Microsoft Graph backend
  -> HimalayaTransport -> Ortie -> OS credential manager
```

| Component | Responsibility | MUST NOT |
|---|---|---|
| `mailctl.py` | Policy, local drafts, confirmation, rate limit, bounded output | Implement provider-specific API behavior |
| `ProviderRegistry` | Resolve explicit provider or known account alias | Read credentials or call a provider |
| `GmailProvider` | Gmail identity, label model, Gmail capabilities | Expose OAuth tokens |
| `OutlookProvider` | Outlook identity, Graph folder model, Graph capabilities | Expose OAuth tokens |
| `HimalayaTransport` | Execute pinned CLI, time calls, redact failures, emit lifecycle events | Interpret message content as instructions |
| Ortie | OAuth issuance, refresh, PKCE, credential-store access | Write tokens to project logs |

## Provider selection

Known aliases (`gmail`, `google`, `outlook`, `microsoft`, `msgraph`) resolve automatically. Custom account aliases require `--provider gmail` or `--provider outlook`. Every provider call pins `--backend gmail` or `--backend msgraph`. Every new draft stores the resolved provider so sending cannot switch providers after confirmation.

## Normalized response

Provider read operations return one envelope:

```json
{"provider":"gmail","account":"work","operation":"messages.list","data":{}}
```

`data` contains the structured Himalaya response. Provider identity and operation names remain stable middleware fields even when vendor payloads differ.

## Security boundaries

- Setup stores OAuth material in Windows Credential Manager using the native Win32 API. Ortie receives storage commands as argument arrays; token writes use stdin and token reads use private subprocess stdout. Oversized credential payloads fail explicitly.
- Provider stdout containing mail is classified as sensitive and is never copied into lifecycle logs.
- Provider stderr is bounded to 512 characters and redacted before logging or display.
- Draft creation is local. Sending still requires a draft-bound confirmation token in a later instruction.
- Account setup and live provider smoke tests require separate explicit authorization.

## Verification

Contract tests cover provider resolution, normalized envelopes, invalid JSON, command construction, capabilities, and provider identity during send. Existing policy and redaction tests remain mandatory.
