param(
    [switch]$BuildInstaller
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) {
    throw 'Create .venv and install the desktop and build extras first.'
}

& $pythonExe -m PyInstaller --noconfirm --clean --windowed --onefile --name SecurePendrivePrototype --distpath (Join-Path $projectRoot 'dist') --workpath (Join-Path $projectRoot 'build') --specpath (Join-Path $projectRoot 'build') (Join-Path $projectRoot 'run_desktop.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }

if ($BuildInstaller) {
    $compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $compiler) { throw 'Inno Setup ISCC.exe is required for -BuildInstaller.' }
    & $compiler.Source (Join-Path $projectRoot 'installer\SecurePendrivePrototype.iss')
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup build failed.' }
}
