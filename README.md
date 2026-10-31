# secure_data_storage
SECURE PENDRIVE is a software-based secure storage solution designed to protect files through AES-256-GCM encryption, password-based authentication, recovery keys, and trusted-device verification. It provides encrypted file management, secure backups, version history, and offline access through a dedicated Windows application. 

## Development status

The current code is an **experimental command-line storage prototype**. It is not security-reviewed and must not be used for valuable data. The Windows app, trusted-device unlock, backup, Recycle Bin, lockout, and signed updates are planned but not implemented.

Install with Python 3.11 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e . pytest
.\.venv\Scripts\python.exe -m pytest -q --basetemp .pytest-tmp
```

Prototype commands (each asks for the password without echoing it):

```powershell
.\.venv\Scripts\python.exe -m secure_pendrive.cli init .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli import .\demo.spv .\example.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli list .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli export .\demo.spv example.txt .\restored.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli change-password .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli regenerate-recovery .\demo.spv
```

Store the displayed recovery key somewhere safe. The prototype keeps encrypted data in the named directory. The export command requires password entry on each invocation. All commands are offline.
