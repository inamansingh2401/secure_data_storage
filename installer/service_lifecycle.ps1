param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Install', 'Remove')]
    [string]$Action
)

# Runs only from the elevated, fixed-location development installer.
$ErrorActionPreference = 'Stop'
$serviceName = 'SecurePendrivePrototypeSvc'
$installRoot = [System.IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
$expectedRoot = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'SecurePendrivePrototype')).TrimEnd('\')
$serviceRoot = Join-Path $installRoot 'service'
$serviceExe = Join-Path $serviceRoot 'SecurePendrivePrototypeService.exe'
$principal = [System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The service installer requires administrator privileges.'
}
if (-not [string]::Equals($installRoot, $expectedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'The service must be installed in the fixed Program Files directory.'
}

function Get-InstalledService {
    return Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
}

function Assert-OwnedService($service) {
    if ($null -eq $service) { return }
    $expectedBinary = '"' + $serviceExe + '"'
    if ($service.PathName -ne $expectedBinary -or $service.StartName -ne 'LocalSystem') {
        throw 'A service with this name exists at a different path or account.'
    }
}

function Remove-InstalledService {
    $service = Get-InstalledService
    if ($null -eq $service) { return }
    Assert-OwnedService $service
    if ($service.State -ne 'Stopped') {
        Stop-Service -Name $serviceName -ErrorAction Stop
        (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows could not delete the service.' }
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        if ($null -eq (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'Windows still has the service open; installation files were preserved.'
}

if ($Action -eq 'Remove') {
    Remove-InstalledService
    exit 0
}

foreach ($path in @($installRoot, $serviceRoot, $serviceExe)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing installed service path: $path" }
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing a reparse point in the service path: $path"
    }
}
if (@(Get-ChildItem -LiteralPath $serviceRoot -Recurse -Force |
        Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint }).Count -ne 0) {
    throw 'The service bundle contains a reparse point.'
}
if ($null -ne (Get-InstalledService)) {
    throw 'The service already exists; remove the older prototype installation first.'
}

$created = $false
try {
    & icacls.exe $installRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the application directory.' }
    $smoke = Start-Process -FilePath $serviceExe -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
    if ($smoke.ExitCode -ne 0) { throw 'The installed service failed its startup check.' }
    New-Service -Name $serviceName -BinaryPathName ('"' + $serviceExe + '"') `
        -DisplayName 'Secure Pendrive Prototype Device Service' -StartupType Automatic `
        -Description 'Signals USB changes to the signed-in Secure Pendrive application.' | Out-Null
    $created = $true
    Assert-OwnedService (Get-InstalledService)
    Start-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
} catch {
    if ($created) {
        try { Remove-InstalledService } catch { Write-Warning $_ }
    }
    throw
}
