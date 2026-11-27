[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('gmail', 'outlook')][string]$Provider,
    [string]$OAuthClientFile,
    [string]$Account,
    [string]$BrowserProfile,
    [switch]$AuthorizeOnly,
    [switch]$ConfigureOnly
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
foreach ($tool in @('ortie', 'himalaya')) {
    if (-not (Test-Path -LiteralPath (Join-Path $projectRoot ".tools\bin\$tool.exe"))) {
        throw 'Run scripts/install-tools.ps1 first.'
    }
}
if ($AuthorizeOnly -and $ConfigureOnly) { throw 'Choose one setup mode.' }
$python = Get-Command python -ErrorAction Stop
$setupArgs = @('--provider', $Provider)
if ($Account) { $setupArgs += @('--account', $Account) }
if ($BrowserProfile) { $setupArgs += @('--browser-profile', $BrowserProfile) }
if ($OAuthClientFile) { $setupArgs += @('--oauth-client-file', $OAuthClientFile) }
if ($AuthorizeOnly) { $setupArgs += '--authorize-only' }
if ($ConfigureOnly) { $setupArgs += '--configure-only' }
& $python.Source (Join-Path $projectRoot 'src\account_setup.py') @setupArgs
exit $LASTEXITCODE
