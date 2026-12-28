[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path (Get-Location) 'dist'),
    [switch] $SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

if (-not $SkipBuild) {
    Push-Location $repoRoot
    try {
        & cargo build --release -p agent -p viewer -p system_service -p deskomega
        if ($LASTEXITCODE -ne 0) { throw "Cargo release build failed with exit code $LASTEXITCODE." }
    } finally {
        Pop-Location
    }
}

$versionLine = Select-String -Path (Join-Path $repoRoot 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $versionLine) { throw 'Could not determine workspace version from Cargo.toml.' }
$version = [regex]::Match($versionLine.Line, '^version\s*=\s*"([^"]+)"').Groups[1].Value
$tagName = [Environment]::GetEnvironmentVariable('GITHUB_REF_NAME')
if ($tagName -and $tagName.StartsWith('v') -and $tagName.Substring(1) -ne $version) {
    throw "Release tag '$tagName' does not match workspace version '$version'."
}
$releaseDirectory = Join-Path $repoRoot 'target\release'
$binaryNames = @('deskomega.exe', 'agent.exe', 'viewer.exe', 'system_service.exe')
foreach ($name in $binaryNames) {
    if (-not (Test-Path -LiteralPath (Join-Path $releaseDirectory $name) -PathType Leaf)) {
        throw "Release binary missing: $(Join-Path $releaseDirectory $name)"
    }
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$packageName = "DeskOmega-$version-windows-x64"
$zipPath = Join-Path $OutputDirectory "$packageName.zip"
if (Test-Path -LiteralPath $zipPath) { throw "Refusing to overwrite existing release archive: $zipPath" }
$stage = Join-Path $OutputDirectory ".stage-$packageName-$([guid]::NewGuid().ToString('N'))"

try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($name in $binaryNames) {
        Copy-Item -LiteralPath (Join-Path $releaseDirectory $name) -Destination (Join-Path $stage $name)
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-DeskOmega.ps1') -Destination (Join-Path $stage 'Install-DeskOmega.ps1')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Destination (Join-Path $stage 'README.md')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'config') -Destination (Join-Path $stage 'config') -Recurse
    Copy-Item -LiteralPath (Join-Path $repoRoot 'docs') -Destination (Join-Path $stage 'docs') -Recurse
    Copy-Item -LiteralPath (Join-Path $repoRoot 'SECURITY.md') -Destination (Join-Path $stage 'SECURITY.md')

    $hashes = foreach ($name in $binaryNames) {
        $hash = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $stage $name)
        "$($hash.Hash.ToLowerInvariant())  $name"
    }
    Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Value $hashes -Encoding ascii
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
    $archiveHash = Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath
    Set-Content -LiteralPath "$zipPath.sha256" -Value "$($archiveHash.Hash.ToLowerInvariant())  $(Split-Path -Leaf $zipPath)" -Encoding ascii
    Write-Host "Created $zipPath"
    Write-Host "SHA-256 $($archiveHash.Hash.ToLowerInvariant())"
} finally {
    if (Test-Path -LiteralPath $stage -PathType Container) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
