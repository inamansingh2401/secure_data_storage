# secure_data_storage
SECURE PENDRIVE is a software-based secure storage solution designed to protect files through AES-256-GCM encryption, password-based authentication, recovery keys, and trusted-device verification. It provides encrypted file management, secure backups, version history, and offline access through a dedicated Windows application. 

## Development status

The current code is an **experimental storage prototype with a Safe Vault desktop dashboard**. It is not security-reviewed and must not be used for valuable data. Trusted-device unlock and credential-gated uninstall have development-only paths; fully verified physical USB handling, scheduled backups, lockout, signed updates, and the production installer are not implemented.

## Download the Windows prototype

[Download Safe Vault Prototype installer (.exe)](https://github.com/inamansingh2401/secure_data_storage/raw/refs/heads/main/downloads/SafeVaultPrototype-Setup-0.1.6.exe) · [SHA-256 checksum](downloads/SafeVaultPrototype-Setup-0.1.6.exe.sha256)

This unsigned development installer contains the desktop application and Windows device service. Windows may show a security warning. Keep antivirus and Windows Defender enabled while testing, and use only a disposable vault until the project has been security-reviewed. The installer requires administrator permission; the newest package has passed build and frozen executable checks, but installation of this exact build has not yet been verified on a machine.

Version 0.1.2 shows mounted removable drives at startup. A drive with one vault at its root or in a direct child folder shows a centered unlock screen with passphrase, recovery-key, and trusted-device choices; a drive with no detected vault offers sign up, creates `SafeVault` without formatting the drive, shows the recovery key, and registers the current Windows laptop for automatic unlock only if that box is ticked (off by default). Sign up accepts a vault name and full name, plus optional email, contact number, organisation, and PNG/JPEG photo (up to 256 KB); these profile fields are stored in the encrypted manifest and never uploaded. The user creates the 10–64 character passphrase, and easily guessed ones are refused; the vault independently generates a random 56-character recovery key (excluding separators). Password attempt lockout is not implemented yet, so the interface does not display a misleading lockout timer. A drive with multiple visible vaults or a pre-existing `SafeVault` folder is not initialized automatically. The scan does not search deeper folders, so the existing-vault picker remains available for older layouts. To install this build over the earlier prototype, uninstall the earlier version first; the development installer does not yet perform upgrades in place.

Version 0.1.3 adds the Safe Vault shield icon to the executable, Windows window/taskbar, installer, and shortcuts. The icon assets are generated reproducibly with `python scripts/build_icon.py`.

Version 0.1.4 connects more of the desktop controls to the encrypted backend: rename, Recycle Bin restore, saved-version restore, vault integrity verification, backup restore to a separate new folder, passphrase change, and recovery-key regeneration. Backup restore requires both the password and recovery key. The two temporary unlocked views used for credential changes and backup restore are closed after use. Automatic backup scheduling, activity history, and notifications remain future work.

Version 0.1.5 checks the copied credential header before publishing a backup, creates new vault folders exclusively, and locks an open session when its `chunks` directory is replaced or becomes a reparse point. These checks reduce filesystem redirection risk; path-based file operations still need a Windows handle-based race review. The current-user uninstall credential gate does not cover a different administrator account used for UAC elevation. This remains a release gate. The code review report for 0.1.4 is kept separately in the Codex Security workspace; the four findings there describe the pre-fix revision.

Version 0.1.6: the recovery key can export files and set a new passphrase after a forgotten one (`reset-password` in the CLI), while backups and copies made before the reset still need the old passphrase; a manual or inactivity lock on a trusted laptop needs a credential or a USB reconnect to reopen; a damaged index copy is reported instead of silently showing older files; new vaults authenticate their full header; Recycle Bin files can be permanently deleted to free drive space, although earlier backups still contain them; long file operations run in the background with progress and Cancel; and the desktop interface was reworked. Passphrases over 16 characters cannot be entered in 0.1.5 or earlier.

Not yet in a published installer: several files, or a whole folder with its subfolders, can be imported at once. Each such import is saved in one step, so cancelling adds nothing. Links and unreadable files are left out and listed.

Install with Python 3.11 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[desktop,build]" pytest
.\.venv\Scripts\python.exe -m pytest -q --basetemp .pytest-tmp
```

Prototype commands (each asks for the password without echoing it):

```powershell
.\.venv\Scripts\python.exe -m secure_pendrive.cli init .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli import .\demo.spv .\example.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli import-folder .\demo.spv .\photos
.\.venv\Scripts\python.exe -m secure_pendrive.cli list .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli export .\demo.spv example.txt .\restored.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli change-password .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli regenerate-recovery .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli reset-password .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli mkdir .\demo.spv docs
.\.venv\Scripts\python.exe -m secure_pendrive.cli rename .\demo.spv example.txt docs/example.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli trash .\demo.spv docs/example.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli list-trash .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli restore .\demo.spv ITEM_ID
.\.venv\Scripts\python.exe -m secure_pendrive.cli delete-permanently .\demo.spv ITEM_ID
.\.venv\Scripts\python.exe -m secure_pendrive.cli empty-trash .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli versions .\demo.spv docs/example.txt
.\.venv\Scripts\python.exe -m secure_pendrive.cli restore-version .\demo.spv docs/example.txt 0
.\.venv\Scripts\python.exe -m secure_pendrive.cli verify .\demo.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli backup .\demo.spv .\demo-backup
.\.venv\Scripts\python.exe -m secure_pendrive.cli restore-backup .\demo-backup .\restored.spv
.\.venv\Scripts\python.exe -m secure_pendrive.cli register-host F:\MyVault
.\.venv\Scripts\python.exe -m secure_pendrive.cli revoke-host F:\MyVault
```

Store the displayed recovery key somewhere safe. The prototype keeps encrypted data in the named directory. The export command requires password entry on each invocation. All commands are offline.

The storage engine serializes writers with a local lock. It bounds untrusted record reads and copies only referenced encrypted chunks into backups. New containers authenticate the recovery-regeneration counter in their key envelopes; older prototype containers retain their original format until recovery regeneration. Each open session checks its container directory identity before storage operations and between file chunks. The desktop shell checks every 500 ms and also locks when Windows reports removal of the drive containing the open container. The service source receives USB and volume interface changes and sends device signals through a user-restricted named pipe. The app accepts those signals only from the SCM-reported running service process. This channel never carries passwords, keys, or plaintext. The development installer registers and starts the service from Program Files; broader device testing and path-swap race review remain open. The backend can register or replace one trusted host after checking both the current password and recovery key. It persists a user-scoped, signing-only CNG key and a separate DPAPI-protected host secret. New host registrations authenticate the full header under the MEK. The host-unlock path proves possession with a fresh one-use challenge, opens the DPAPI secret, unwraps the host MEK envelope, and verifies the header and committed manifest. Older prototype host registrations need replacement with both credentials before this path can use them. The one-use challenge binds the container ID and app session ID. The desktop automatically unlocks a bound removable volume only after matching recent native and authenticated service arrival events, and locks an automatically opened session if the service stops. The per-user binding records a Windows volume GUID, container location, and host registration ID; it is not a hardware secret or a guarantee against cloning. Replacement revokes the old host only in the latest container state, not in copied snapshots. Backup rotation, scheduling, and interrupted-power testing remain future work. A physical USB device is not needed for the automated tests above.

Launch the Safe Vault desktop with `.\.venv\Scripts\python.exe -m secure_pendrive.desktop`. Its dashboard follows the supplied dark reference layout and shows the connected vault's actual file sizes and drive capacity. The locked dashboard supports setup and password unlock. My Files provides file listing, import, password-confirmed export, folder creation, rename, Recycle Bin move, and restore. Versions lists saved file versions and restores a selected one while preserving the previous current version in history. Backup & Recovery supports manual backup, integrity verification, and restore to a separate new folder with both credentials. Settings provides passphrase change, recovery-key regeneration, and manual lock. Backup status is session-only, and scheduling and activity history show unavailable states rather than invented data. The five-minute inactivity lock remains active. Run `scripts\build_windows.ps1 -BuildInstaller` to build the desktop and separate service executables plus the Inno Setup package. The installer requires administrator rights, installs the service under Program Files, and starts it automatically. The service executable has a dependency-free event protocol and a frozen `--self-test`. The desktop build excludes a conflicting ICU DLL so Qt uses the Windows ICU library. The frozen desktop executable supports `--self-test` for a startup check. For a registered host, interactive uninstall asks for the current password and recovery key, revokes that host in the current USB vault state, then removes the app and service. Unattended uninstall refuses a registered host; an installation with no saved host binding may be removed without credentials. The encrypted USB files are preserved. **These prototype binaries are unsigned and unsuitable for release**; an administrator or a different Windows account can bypass this software-only gate, and copied older vault snapshots can retain the old registration.

For development-only trusted-host setup, create or open a container on a mounted removable drive, then use **Settings → Register This Laptop** in Safe Vault. It asks for the current password and recovery key, creates the host credentials, and saves a local USB volume binding. The equivalent CLI command is `register-host`. Reconnect the drive while the desktop app and installed service are running to test automatic unlock. Settings also offers **Revoke Trusted Laptop**; the equivalent `revoke-host` command verifies both credentials and removes the current registration while keeping encrypted files. If the binding, service, profile, or host proof is unavailable, use ordinary password unlock. The service does not read passwords, recovery keys, or vault data. The installer offers to launch Safe Vault after an interactive installation.

If local credential deletion fails after vault revocation, `revoke-host` can be run again with both credentials to retry cleanup. Uninstall refuses damaged binding and secret directories so a missing or unreadable record does not silently authorize removal. These software checks do not prevent an administrator from deleting local state or using an older copied vault snapshot.

## Physical USB validation

On 2026-11-02, an approximately 8 GB FAT32 USB drive was tested as `F:\`. The isolated test folder passed a 4 MiB + 257 byte encrypted file round trip, password and recovery unlock, session identity check, backup, and restore. A real unplug/reconnect produced Windows volume removal and arrival events. With a disposable container open, removal closed the desktop vault before reconnection. The test folder was removed; existing files at the USB root were not used. These checks did not cover power-loss recovery or larger FAT32 files.

On 2027-01-01, the current source was tested on an 8 GB FAT32 drive as `G:\`. The storage probe passed, and the desktop screens opened a hand-picked vault, refused a wrong passphrase, reset the passphrase with the recovery key, and exported an identical file. A real unplug locked the open vault, and the reconnect was detected. Automatic unlock on reconnect was not repeated in this run.

The repeatable hardware probes are `python -m scripts.physical_usb_smoke F:\`, `python -m scripts.usb_event_probe F`, and `python -m scripts.usb_session_probe F:\`. The event probes require a person to unplug and reconnect the selected drive while they run. The storage and session probes create only a uniquely named test folder and check its marker before cleanup.

The same FAT32 drive subsequently passed temporary installed-service tests. The manually started service ran as LocalSystem from an administrator-protected `Program Files` test directory, and actual removal and arrival events reached the signed-in app through the restricted pipe. A disposable registered vault then unlocked after both a service arrival and matching volume arrival: CNG proof, DPAPI secret opening, MEK envelope, and file integrity all passed without password entry. A later test saved a local volume binding and confirmed that the ordinary desktop application automatically opened the disposable vault after a real reconnect. The temporary service and test directory were removed afterward. The probes are `python -m scripts.service_event_probe`, `python -m scripts.trusted_host_arrival_probe F:\`, and `python -m scripts.desktop_auto_unlock_probe F:\`; `scripts\temporary_service.ps1` is a development-only elevated install/remove helper. The development installer was also installed and uninstalled on this machine: the installed service ran as LocalSystem with Automatic startup from a protected Program Files directory, its executable hash matched the built service, and uninstall removed the service, files, and registry entry. That installer test did not repeat the physical USB reconnect.

The uninstall credential path was tested with `python -m scripts.uninstall_auth_probe F:\ "C:\Program Files\SecurePendrivePrototype\SecurePendrivePrototype.exe"`. Its disposable vault showed that the frozen app refused unattended uninstall while bound, accepted valid revocation, and preserved the encrypted file. The actual Inno uninstaller returned a failure code and left the service and files in place while a binding existed; after removing that disposable binding, uninstall completed and removed the service. All probe folders and credentials were cleaned up.
