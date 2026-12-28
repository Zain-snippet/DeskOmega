[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path (Get-Location) 'dist'),
    [switch] $SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

$versionLine = Select-String -Path (Join-Path $repoRoot 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $versionLine) { throw 'Could not determine workspace version from Cargo.toml.' }
$version = [regex]::Match($versionLine.Line, '^version\s*=\s*"([^"]+)"').Groups[1].Value
$tagName = [Environment]::GetEnvironmentVariable('GITHUB_REF_NAME')
if ($tagName -and $tagName.StartsWith('v') -and $tagName.Substring(1) -ne $version) {
    throw "Release tag '$tagName' does not match workspace version '$version'."
}

Push-Location $repoRoot
try {
    if (-not $SkipBuild) {
        & cargo build --release -p agent -p viewer -p system_service -p deskomega
        if ($LASTEXITCODE -ne 0) { throw "Cargo application build failed with exit code $LASTEXITCODE." }
    }

    $releaseDirectory = Join-Path $repoRoot 'target\release'
    $packageName = "DeskOmega-Setup-$version"
    $installerPath = Join-Path $OutputDirectory "$packageName.exe"
    if (Test-Path -LiteralPath $installerPath) { throw "Refusing to overwrite existing installer: $installerPath" }
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $stage = Join-Path $OutputDirectory ".payload-$([guid]::NewGuid().ToString('N'))"

    try {
        New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($name in @('deskomega.exe', 'agent.exe', 'viewer.exe', 'system_service.exe')) {
            $source = Join-Path $releaseDirectory $name
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Release binary missing: $source" }
            Copy-Item -LiteralPath $source -Destination (Join-Path $stage $name)
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'config') -Destination (Join-Path $stage 'config') -Recurse

        $env:DESKOMEGA_SETUP_PAYLOAD_DIR = $stage
        & cargo build --release -p deskomega_setup --features embedded-payload
        if ($LASTEXITCODE -ne 0) { throw "Embedded installer build failed with exit code $LASTEXITCODE." }
        $setupBinary = Join-Path $releaseDirectory 'deskomega_setup.exe'
        if (-not (Test-Path -LiteralPath $setupBinary -PathType Leaf)) { throw "Installer executable missing: $setupBinary" }
        Copy-Item -LiteralPath $setupBinary -Destination $installerPath

        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installerPath).Hash.ToLowerInvariant()
        Set-Content -LiteralPath "$installerPath.sha256" -Value "$hash  $(Split-Path -Leaf $installerPath)" -Encoding ascii
        Write-Host "Created $installerPath"
        Write-Host "SHA-256 $hash"
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item Env:\DESKOMEGA_SETUP_PAYLOAD_DIR -ErrorAction SilentlyContinue
    }
} finally {
    Pop-Location
}
