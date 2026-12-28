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
    [switch] $PurgeData,
    [switch] $Launch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = 'DeskOmegaSystemService'
$deskOmegaProcessName = 'DeskOmega'
$binaryNames = @('deskomega.exe', 'agent.exe', 'viewer.exe', 'system_service.exe')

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

function Stop-RunningDeskOmega {
    # DeskOmega.exe keeps agent.exe/viewer.exe in a Job Object, so closing it
    # also terminates its children. Ask the main window to close first so it
    # revokes the host session and clears its temporary passcode profile; fall
    # back to forced termination if it does not exit promptly.
    $processes = @(Get-Process -Name $deskOmegaProcessName -ErrorAction SilentlyContinue)
    if ($processes.Count -eq 0) { return }

    Write-Host 'Stopping running DeskOmega...'
    foreach ($proc in $processes) {
        if ($proc.MainWindowHandle -ne 0) { [void]$proc.CloseMainWindow() }
    }
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-Process -Name $deskOmegaProcessName -ErrorAction SilentlyContinue).Count -eq 0) {
            return
        }
        Start-Sleep -Milliseconds 200
    }
    foreach ($proc in @(Get-Process -Name $deskOmegaProcessName -ErrorAction SilentlyContinue)) {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction Stop
        } catch {
            throw "Could not stop running DeskOmega.exe (PID $($proc.Id)): $($_.Exception.Message). Close DeskOmega manually and re-run this script."
        }
    }
    Start-Sleep -Milliseconds 300
    if (@(Get-Process -Name $deskOmegaProcessName -ErrorAction SilentlyContinue).Count -gt 0) {
        throw 'DeskOmega.exe is still running. Close DeskOmega manually and re-run this script.'
    }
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

    if ($PSCmdlet.ShouldProcess('DeskOmega.exe', 'Stop running DeskOmega so its binaries can be removed')) {
        Stop-RunningDeskOmega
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

# Stop a running DeskOmega first: its Job Object kills agent.exe/viewer.exe,
# and its binaries cannot be replaced while it is running.
if ($PSCmdlet.ShouldProcess('DeskOmega.exe', 'Stop running DeskOmega before upgrading installed files')) {
    Stop-RunningDeskOmega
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
$deskOmegaExe = Join-Path $InstallDirectory 'deskomega.exe'
Write-Host "Launch the app with: `"$deskOmegaExe`" (or re-run this installer with -Launch)."
Write-Host "To uninstall while retaining data: .\Install-DeskOmega.ps1 -Action Uninstall"

if ($Launch) {
    if ($PSCmdlet.ShouldProcess($deskOmegaExe, 'Launch DeskOmega')) {
        if (-not (Test-Path -LiteralPath $deskOmegaExe -PathType Leaf)) {
            throw "DeskOmega executable not found after install: $deskOmegaExe"
        }
        Start-Process -FilePath $deskOmegaExe -WorkingDirectory $InstallDirectory | Out-Null
        Write-Host "Launched $deskOmegaExe"
    }
}
