# -*- mode: python ; coding: utf-8 -*-
"""Windows onedir build. Exclude a conflicting third-party ICU runtime."""

from pathlib import Path

project_root = Path(SPECPATH).parent

a = Analysis(
    [str(project_root / "run_desktop.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=[(str(project_root / "assets" / "safe_vault.ico"), "assets")],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

# QtCore on this Windows build loads the OS ICU API. PyInstaller also finds an
# unrelated ICU 78 runtime and places it at the bundle root, where it shadows
# Windows' ICU DLL and causes an entry-point failure before the app starts.
a.binaries = [item for item in a.binaries if Path(item[0]).name.lower() not in {"icuuc.dll", "icudt78.dll"}]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="SecurePendrivePrototype",
          debug=False, strip=False, upx=False, console=False,
          icon=str(project_root / "assets" / "safe_vault.ico"))
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False,
               name="SecurePendrivePrototype")
