# Safe Vault (secure_data_storage): project notes

Read this first; open source files only for the part you are changing.
Reviewed at commit `ff8ef36` (v0.1.5) plus the fixes and UI changes listed below. Update it when behaviour changes.

## Core concept

A Windows-only, fully offline desktop app that keeps files in an encrypted folder ("vault"/"container") on a USB drive.
Three ways to open it: passphrase, recovery key, or automatically on one registered ("trusted") laptop.
It locks when the drive is removed, after 5 minutes idle, or on request. It is an unreviewed prototype: the README says not to use it for valuable data.

Python 3.11+, PySide6 (Qt), `cryptography`, `argon2-cffi`, `filelock`, `pywin32`; packaged with PyInstaller and Inno Setup.

## Keys

```
passphrase --Argon2id (64 MiB, 3 passes, 4 lanes)--+
recovery key (random 256-bit, 56 base32 chars) ----+--> unwrap MEK (random, one per vault)
host secret (random, DPAPI-protected on laptop) ---+        |
                                                            +--> manifest (names, folders, versions, bin, profile)
                                                            +--> FEK (random, one per file version) --> 4 MiB chunks
```

- Everything is AES-256-GCM with an **all-zero nonce**. This is safe only because HKDF derives a fresh key for every envelope (random ID) and chunk (version ID + index). Never encrypt twice under one derived key.
- Changing the passphrase or recovery key re-wraps the MEK. The MEK and file data do not change, so old copies of the vault still open with old credentials.

## Vault on disk

| Path | Content |
| --- | --- |
| `header.json` | Plaintext: container ID, KDF salt/params, wrapped MEKs, regeneration count, host record, optional header MAC |
| `slot0.json`, `slot1.json` | Encrypted manifest, written alternately (`generation % 2`); highest valid generation wins |
| `chunks/<version>-<index>.bin` | Encrypted file chunks, never modified |
| `.writer.lock` | Inter-process writer lock |

Write order: chunks, then manifest. Every write is temp file + fsync + atomic replace (`_atomic`).

## Code map (`secure_pendrive/`)

| File | Role |
| --- | --- |
| `engine.py` | All crypto and storage: `Container` create/unlock/import/read/trash/versions/backup/restore/credentials/host. `@_writer` = lock + session check |
| `session.py` | `SessionGuard`: closes the vault if its folder, `chunks`, or ID changes |
| `desktop.py` | `VaultWindow`: lock screen, setup, all button actions, timers, auto-unlock |
| `dashboard_ui.py` | Look only: `STYLE`, icons, title bar, sidebar, cards, `VaultList`, `Dashboard` |
| `usb_discovery.py` | Lists removable drives; finds vaults at the root or one folder down |
| `host_signing.py`, `host_secret.py`, `host_binding.py` | CNG signing key, DPAPI secret, saved USB volume location |
| `device_events.py`, `arrival.py` | Windows volume messages; match them with service events (15 s window) |
| `windows_service.py`, `service_protocol.py`, `service_ipc.py` | LocalSystem service sends only "arrival"/"removal" through a per-user pipe |
| `uninstall_guard.py` | Asks for both credentials before uninstall |
| `lock_state.py` | Marks vaults locked on purpose on a trusted laptop |
| `bulk_import.py` | Plans a folder import: skips links, junctions, and the open vault. `Container.import_files` then adds everything in one commit |
| `cli.py` | Command-line version; passphrase only, except `reset-password` |

Auto-unlock: service event + volume event -> saved binding matches -> CNG challenge -> DPAPI secret -> MEK -> header MAC check.
Design intent is in the three `SECURE_PENDRIVE_V1_*.md` files. The Addendum is the most specific.

## Run and test

```powershell
python -m pip install -e ".[desktop,build]" pytest
python -m secure_pendrive.desktop
python -m pytest -q
```

UI tests run only on Windows. On Linux they skip, and `test_host_binding.py::test_binding_capture_...` fails because it needs drive letters and has no skip marker.

## Flaws

"Reproduced" = triggered by running the code. "Read" = found by reading it.

### Fixed after `ff8ef36`
- F1. **Recovery key could not get files back.** A recovery session can now export and set a new passphrase (`Container.reset_password`, CLI `reset-password`). Backup restore and host registration still need both credentials.
- F2. **Lock was bypassed on a trusted laptop.** A manual or idle lock writes a marker (`lock_state.py`); the "Unlock with This Trusted Laptop" button then needs a credential. Reconnecting the USB still auto-unlocks by design, and closing the app is not marked.
- F3. **Setup trusted every laptop.** Now an opt-in checkbox, off by default.
- F4. **Silent rollback.** `Container.index_damaged` is set when a slot is unreadable; the UI and CLI warn. Still open: a slot file that was *deleted* or replaced with an older valid copy is not detected (a restored backup legitimately has one slot).
- F5. **Weak passphrases.** 10-64 characters, and `check_new_password` refuses predictable ones when setting (never when unlocking). Offline guessing on a copied vault still has no limit, and there is no attempt lockout.
- F8. **Header MAC** is now set on every new vault. Older vaults gain it on host registration or revocation.
- F10. **Export errors** now name the real cause, such as a full disk.

### Open: medium
- F6. **Space is only partly reclaimed.** `delete_from_trash` permanently deletes Recycle Bin items: it rewrites both slots before unlinking chunks (keep that order) and refuses if `index_damaged`. Still open: no version pruning, and an import or delete cut off by power loss or USB removal can leave orphan chunks (failed or cancelled imports now clean up). *Reproduced (orphans).*
- F7. **Fixed for file work.** Import, export, verify, backup, and restore run in `_Job` (a `QThread`) through `VaultWindow._run(title, work, vault)`, with progress and Cancel. Engine methods take `progress(done, total)`, which may raise `OperationCancelled`. Unlocking and credential changes (Argon2, under a second) and permanent delete still run on the UI thread.
- F9. **Fixed Argon2 parameters.** `unlock` rejects any others, so the cost cannot be raised without a format migration.
- F11. **The host challenge adds little.** The same process creates, signs, and checks it; the real protection is DPAPI, so malware running as the user can open the vault.
- F12. **No CI.** UI tests skip off Windows, so nothing checks them automatically.

### Open: low
- F13. About 137 MB of unsigned installers are committed in `downloads/`; use GitHub Releases. No LICENSE file; dependency versions are not pinned.
- F14. Versions store no date, folders cannot be renamed or deleted, and file modified times are lost.
- F15. Activity Logs and notifications are placeholders. The docs promise lockout, scheduled backup, logs, and signed updates that do not exist yet.

### Sound; do not "fix"
Zero nonces with per-use keys, chunk AAD binding (order, count, size), atomic writes, path validation, reparse-point checks, and a service that never sees secrets.

## UI changes made after `ff8ef36`

- One stylesheet on the window, so dialogs and scrollbars are dark too. Text sized in pixels.
- Edge resizing, Windows snap, double-click to maximize, minimum size 960x600, opening size fitted to the screen.
- File lists show type, size, and an empty message; buttons enable only for a valid selection; selection survives refresh.
- Dashboard shows real vault size (including versions and bin) and drive space.
- Show/hide passphrase, Lock button in the sidebar, Ctrl+L, recovery key needs an "I have saved this" tick.
- Bugs fixed: crash if the vault locks behind an open dialog; uncaught disk errors; second backup to the same folder failing; drive list closing every 2 seconds.
- Removed unreachable `create_container` and `recover_selected_usb`. Tests: `tests/test_desktop_ui.py`.

- Picking a vault folder by hand (several vaults, or one the scan missed) now leads to the normal unlock page, so the recovery key works there too. `_chosen_vault` holds the pick until lock or "Refresh drives".
- The unlock page fits the minimum window; optional profile fields in setup are collapsed; weak passphrases are refused before the confirmation prompt; a long vault path wraps in Settings.

UI rules: colours and styles belong in `dashboard_ui.STYLE`; call `_open_vault()` after any dialog; run slow file work through `_run()` and short waits in `_busy()`; `Container.close()` can happen while a worker runs, so read `self.mek` before `_check_session()` when writing; tests find buttons by their exact text.
