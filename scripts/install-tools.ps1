[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $projectRoot '.tools\bin'
$downloadDir = Join-Path $projectRoot '.tools\downloads'

$tools = @(
    @{
        Name = 'himalaya'
        Version = '2.1.0'
        Url = 'https://github.com/pimalaya/himalaya/releases/download/v2.1.0/himalaya.x86_64-windows.zip'
        Sha256 = 'dd2682bf61baabd52c1dfead872e09156862b9b3ea076595a1f7f9559c8d4435'
    },
    @{
        Name = 'ortie'
        Version = '2.2.0'
        Url = 'https://github.com/pimalaya/ortie/releases/download/v2.2.0/ortie.x86_64-windows.zip'
        Sha256 = '37992f2d6792dd2378acaa6df368a9f168359b58d7d8aca0ac05e5cdd28ebca7'
    }
)

New-Item -ItemType Directory -Force -Path $binDir, $downloadDir | Out-Null

foreach ($tool in $tools) {
    $archive = Join-Path $downloadDir "$($tool.Name)-$($tool.Version).zip"
    $extractDir = Join-Path $downloadDir "$($tool.Name)-$($tool.Version)"

    if (-not (Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest -Uri $tool.Url -OutFile $archive -UseBasicParsing
    }

    $actualHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $tool.Sha256) {
        throw "SHA-256 mismatch for $($tool.Name) $($tool.Version)."
    }

    if (Test-Path -LiteralPath $extractDir) {
        Remove-Item -LiteralPath $extractDir -Recurse -Force
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $extractDir

    $sourceExe = Get-ChildItem -LiteralPath $extractDir -Filter "$($tool.Name).exe" -Recurse |
        Select-Object -First 1
    if (-not $sourceExe) {
        throw "$($tool.Name).exe was not present in the verified archive."
    }

    Copy-Item -LiteralPath $sourceExe.FullName -Destination (Join-Path $binDir "$($tool.Name).exe") -Force
}

$installed = foreach ($tool in $tools) {
    $path = Join-Path $binDir "$($tool.Name).exe"
    [ordered]@{
        name = $tool.Name
        version = $tool.Version
        path = $path
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

[ordered]@{
    event = 'mail.tools.install.completed'
    outcome = 'success'
    tools = $installed
} | ConvertTo-Json -Depth 4 -Compress

