[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Install', 'Uninstall')]
    [string] $Action = 'Install',
    [string] $PackageDirectory = $PSScriptRoot,
    [string] $InstallDirectory = (Join-Path $env:ProgramFiles 'DeskOmega'),
    [string] $DataDirectory = (Join-Path $env:ProgramData 'DeskOmega'),
    [ValidateSet('auto', 'demand', 'disabled')]
    [string] $StartupType = 'auto',
    [ValidateSet('restart', 'none')]
    [string] $Recovery = 'restart',
    [switch] $PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = 'DeskOmegaSystemService'
$binaryNames = @('agent.exe', 'viewer.exe', 'system_service.exe')

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell session (Administrator).'
    }
}

function Quote-NativeArgument([string] $Value) {
    # Paths used here cannot contain quotes; quote them for spaces in Start-Process.
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Invoke-ServiceTool([string[]] $Arguments) {
    $exe = Join-Path $InstallDirectory 'system_service.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "Service executable not found: $exe"
    }
    $argumentLine = ($Arguments | ForEach-Object { Quote-NativeArgument $_ }) -join ' '
    $process = Start-Process -FilePath $exe -ArgumentList $argumentLine -Wait -PassThru -NoNewWindow
    if ($process.ExitCode -ne 0) {
        throw "system_service.exe $($Arguments -join ' ') failed with exit code $($process.ExitCode)."
    }
    return $process.ExitCode
}

function Test-ServiceInstalled {
    & "$env:SystemRoot\System32\sc.exe" query $serviceName *> $null
    return ($LASTEXITCODE -eq 0)
}

function Set-PrivateDataAcl {
    param([string] $Path)
    # Apply the protected ACL to existing children too, not just the data root;
    # otherwise pre-existing logs/state could retain broader inherited access.
    & "$env:SystemRoot\System32\icacls.exe" $Path '/inheritance:r' '/grant:r' `
        '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '/T' *> $null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure permissions on $Path (icacls exit $LASTEXITCODE)." }
}

Assert-Administrator
$InstallDirectory = [IO.Path]::GetFullPath($InstallDirectory)
$DataDirectory = [IO.Path]::GetFullPath($DataDirectory)
$PackageDirectory = [IO.Path]::GetFullPath($PackageDirectory)

if ($Action -eq 'Uninstall') {
    $servicePresent = Test-ServiceInstalled
    if ($servicePresent) {
        $query = & "$env:SystemRoot\System32\sc.exe" query $serviceName 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Could not query service ${serviceName}: $query" }
        $isRunning = ($query -match 'STATE\s+:\s+\d+\s+RUNNING')
        if ($PSCmdlet.ShouldProcess($serviceName, 'Stop and uninstall Windows service')) {
            if ($isRunning) { Invoke-ServiceTool -Arguments @('--stop') }
            Invoke-ServiceTool -Arguments @('--uninstall')
        }
    }

    if ($PSCmdlet.ShouldProcess($InstallDirectory, 'Remove DeskOmega application binaries')) {
        foreach ($name in $binaryNames) {
            $path = Join-Path $InstallDirectory $name
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        }
        if ((Test-Path -LiteralPath $InstallDirectory -PathType Container) -and
            -not (Get-ChildItem -LiteralPath $InstallDirectory -Force | Select-Object -First 1)) {
            Remove-Item -LiteralPath $InstallDirectory -Force
        }
    }

    if ($PurgeData) {
        if ($DataDirectory -eq [IO.Path]::GetPathRoot($DataDirectory)) {
            throw "Refusing to purge a filesystem root: $DataDirectory"
        }
        if ((Test-Path -LiteralPath $DataDirectory -PathType Container) -and
            $PSCmdlet.ShouldProcess($DataDirectory, 'Permanently remove DeskOmega configuration, logs, and state')) {
            Remove-Item -LiteralPath $DataDirectory -Recurse -Force
        }
    } elseif (Test-Path -LiteralPath $DataDirectory) {
        Write-Host "Preserved configuration and service logs at $DataDirectory (use -PurgeData to remove explicitly)."
    }
    Write-Host 'DeskOmega uninstall completed.'
    return
}

$packageBinaries = @{}
foreach ($name in $binaryNames) {
    $path = Join-Path $PackageDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Package is incomplete; required binary missing: $path"
    }
    $packageBinaries[$name] = $path
}
$configSource = Join-Path $PackageDirectory 'config'
if (-not (Test-Path -LiteralPath $configSource -PathType Container)) {
    throw "Package configuration directory missing: $configSource"
}

$wasRunning = $false
$servicePresent = Test-ServiceInstalled
if ($servicePresent) {
    $query = & "$env:SystemRoot\System32\sc.exe" query $serviceName 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not query service ${serviceName}: $query" }
    $wasRunning = ($query -match 'STATE\s+:\s+\d+\s+RUNNING')
    if ($wasRunning -and $PSCmdlet.ShouldProcess($serviceName, 'Stop before upgrading binaries')) {
        Invoke-ServiceTool -Arguments @('--stop')
    }
}

if ($PSCmdlet.ShouldProcess($InstallDirectory, 'Install or upgrade DeskOmega binaries and service')) {
    New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
    $configDirectory = Join-Path $DataDirectory 'config'
    New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null

    # Keep the mutable data/config area writable only by SYSTEM and Administrators.
    Set-PrivateDataAcl -Path $DataDirectory
    # Install the package's explanatory templates only when absent; never replace user edits.
    Get-ChildItem -LiteralPath $configSource -File | ForEach-Object {
        $destination = Join-Path $configDirectory $_.Name
        if (-not (Test-Path -LiteralPath $destination)) {
            Copy-Item -LiteralPath $_.FullName -Destination $destination
        }
    }

    foreach ($name in $binaryNames) {
        Copy-Item -LiteralPath $packageBinaries[$name] -Destination (Join-Path $InstallDirectory $name) -Force
    }

    $auditLog = Join-Path $DataDirectory 'system-service.jsonl'
    Invoke-ServiceTool -Arguments @(
        '--install', '--startup-type', $StartupType, '--recovery', $Recovery,
        '--audit-log', $auditLog
    )

    $shouldStart = ($StartupType -eq 'auto' -or ($wasRunning -and $StartupType -ne 'disabled'))
    if ($shouldStart) {
        Invoke-ServiceTool -Arguments @('--start')
    }
}

Write-Host "DeskOmega installed in $InstallDirectory. Mutable config and service logs: $DataDirectory"
Write-Host "To uninstall while retaining data: .\Install-DeskOmega.ps1 -Action Uninstall"
