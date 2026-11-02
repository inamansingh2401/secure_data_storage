param(
    [switch]$BuildInstaller,
    [switch]$BuildService
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) {
    throw 'Create .venv and install the desktop and build extras first.'
}

& $pythonExe -m PyInstaller --noconfirm --clean --distpath (Join-Path $projectRoot 'dist') --workpath (Join-Path $projectRoot 'build') (Join-Path $projectRoot 'installer\SecurePendrivePrototype.spec')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
$exePath = Join-Path $projectRoot 'dist\SecurePendrivePrototype\SecurePendrivePrototype.exe'
$smoke = Start-Process -FilePath $exePath -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
if ($smoke.ExitCode -ne 0) { throw 'Frozen application startup test failed.' }

# The installer always contains the service bundle, even when the caller omits -BuildService.
if ($BuildService -or $BuildInstaller) {
    & $pythonExe -m PyInstaller --noconfirm --clean --distpath (Join-Path $projectRoot 'dist') --workpath (Join-Path $projectRoot 'build') (Join-Path $projectRoot 'installer\SecurePendriveService.spec')
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller service build failed.' }
    $serviceExe = Join-Path $projectRoot 'dist\SecurePendrivePrototypeService\SecurePendrivePrototypeService.exe'
    $serviceSmoke = Start-Process -FilePath $serviceExe -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
    if ($serviceSmoke.ExitCode -ne 0) { throw 'Frozen service startup test failed.' }
}

if ($BuildInstaller) {
    $compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $compiler) {
        $candidate = Join-Path $env:USERPROFILE 'AppData\Local\Programs\Inno Setup 6\ISCC.exe'
        if (Test-Path -LiteralPath $candidate) { $compiler = Get-Item -LiteralPath $candidate }
    }
    if (-not $compiler) { throw 'Inno Setup ISCC.exe is required for -BuildInstaller.' }
    $compilerPath = if ($compiler.Source) { $compiler.Source } else { $compiler.FullName }
    & $compilerPath (Join-Path $projectRoot 'installer\SecurePendrivePrototype.iss')
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup build failed.' }
}
