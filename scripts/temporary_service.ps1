param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Install', 'Remove')]
    [string]$Action,
    [string]$ExpectedSha256
)

# Development-only SCM test. Never run the service from the writable checkout.
$ErrorActionPreference = 'Stop'
$serviceName = 'SecurePendrivePrototypeSvc'
$installRoot = Join-Path $env:ProgramFiles 'SecurePendrivePrototypeDevService'
$serviceExe = Join-Path $installRoot 'SecurePendrivePrototypeService.exe'
$marker = Join-Path $installRoot '.spv-dev-service'
$principal = [System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'An elevated administrator PowerShell session is required.'
}

function Assert-ExactInstallRoot {
    $programFiles = [System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\')
    $target = [System.IO.Path]::GetFullPath($installRoot).TrimEnd('\')
    if ($target -ne (Join-Path $programFiles 'SecurePendrivePrototypeDevService')) {
        throw 'Unexpected service installation path.'
    }
}

function Remove-TestService {
    Assert-ExactInstallRoot
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.PathName -ne ('"' + $serviceExe + '"')) {
            throw 'Refusing to remove a service whose executable path does not match the test installation.'
        }
        if ($service.State -ne 'Stopped') {
            Stop-Service -Name $serviceName -ErrorAction Stop
            (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
        & sc.exe delete $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'SCM service deletion failed.' }
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 250
        }
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            throw 'SCM still has the service open; installation files were left in place.'
        }
    }
    if (Test-Path -LiteralPath $installRoot) {
        if (-not (Test-Path -LiteralPath $marker)) {
            throw 'Refusing to remove an unmarked installation directory.'
        }
        Remove-Item -LiteralPath $installRoot -Recurse -Force
    }
    Write-Output 'Temporary service removed.'
}

if ($Action -eq 'Remove') {
    Remove-TestService
    exit 0
}

Assert-ExactInstallRoot
if ($ExpectedSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
    throw 'Provide the expected SHA-256 of the built service executable.'
}
if ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $installRoot)) {
    throw 'A service or test installation already exists; refusing to replace it.'
}
$sourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\dist\SecurePendrivePrototypeService')).Path
$sourceExe = Join-Path $sourceRoot 'SecurePendrivePrototypeService.exe'
if ((Get-FileHash -LiteralPath $sourceExe -Algorithm SHA256).Hash -ne $ExpectedSha256.ToUpperInvariant()) {
    throw 'The built service executable hash changed.'
}
$sourceItems = @(Get-ChildItem -LiteralPath $sourceRoot -Recurse -Force)
if (@($sourceItems | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint }).Count -ne 0) {
    throw 'The service bundle contains a reparse point.'
}
$expectedFiles = @{}
foreach ($item in $sourceItems | Where-Object { -not $_.PSIsContainer }) {
    $relative = $item.FullName.Substring($sourceRoot.Length).TrimStart('\')
    $expectedFiles[$relative] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
}

$created = $false
try {
    New-Item -ItemType Directory -Path $installRoot | Out-Null
    & icacls.exe $installRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the service installation directory.' }
    Copy-Item -Path (Join-Path $sourceRoot '*') -Destination $installRoot -Recurse -Force
    Set-Content -LiteralPath $marker -Value $ExpectedSha256.ToUpperInvariant() -Encoding Ascii
    $installedFiles = @(Get-ChildItem -LiteralPath $installRoot -Recurse -File -Force | Where-Object { $_.FullName -ne $marker })
    if ($installedFiles.Count -ne $expectedFiles.Count) { throw 'Service bundle file count changed during installation.' }
    foreach ($item in $installedFiles) {
        $relative = $item.FullName.Substring($installRoot.Length).TrimStart('\')
        if (-not $expectedFiles.ContainsKey($relative) -or
                (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $expectedFiles[$relative]) {
            throw "Service bundle file changed during installation: $relative"
        }
    }
    if ((Get-FileHash -LiteralPath $serviceExe -Algorithm SHA256).Hash -ne $ExpectedSha256.ToUpperInvariant()) {
        throw 'The installed service executable hash does not match.'
    }
    New-Service -Name $serviceName -BinaryPathName ('"' + $serviceExe + '"') -DisplayName 'Secure Pendrive Prototype Device Service' -StartupType Manual -Description 'Temporary device notification service for hardware testing.' | Out-Null
    $created = $true
    $config = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($config.StartName -ne 'LocalSystem' -or $config.PathName -ne ('"' + $serviceExe + '"')) {
        throw 'Unexpected service account or executable path.'
    }
    Start-Service -Name $serviceName
    (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Write-Output "Temporary service running from $installRoot"
} catch {
    if ($created -or (Test-Path -LiteralPath $marker)) {
        try { Remove-TestService } catch { Write-Warning $_ }
    } elseif (Test-Path -LiteralPath $installRoot) {
        Assert-ExactInstallRoot
        Remove-Item -LiteralPath $installRoot -Recurse -Force
    }
    throw
}
