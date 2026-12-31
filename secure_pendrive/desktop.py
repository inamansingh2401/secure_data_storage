"""Early Windows desktop shell for the experimental encrypted container."""

from __future__ import annotations

import base64
import ctypes
import hmac
import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QHBoxLayout, QInputDialog, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QPushButton, QRadioButton, QStackedWidget,
    QVBoxLayout, QWidget,
)

from .engine import Container, ContainerError
from .arrival import ArrivalCorrelation
from .device_events import WindowsVolumeFilter
from .dashboard_ui import AuthShell, Dashboard, Shell, Shield, card, content_page, label, make_icon, MUTED
from .host_binding import HostBindingStore, binding_for, removable_volume_guid
from .session import SessionGuard
from .service_ipc import ServiceEventServer, running_service_pid
from .usb_discovery import DriveVault, inspect_drive, removable_drives


class VaultWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Safe Vault")
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint)
        self.resize(1400, 850)
        self.setMinimumSize(1000, 680)
        self.vault: Container | None = None
        self.root: Path | None = None
        self.guard: SessionGuard | None = None
        self.auto_unlocked = False
        self.auto_service_pid: int | None = None
        self._last_backup_status: str | None = None
        self.arrivals = ArrivalCorrelation()
        self.timer = QTimer(self)
        self.timer.setInterval(5 * 60 * 1000)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.lock)
        self.device_timer = QTimer(self)
        self.device_timer.setInterval(500)
        self.device_timer.timeout.connect(self._check_container)
        self.usb_timer = QTimer(self)
        self.usb_timer.setInterval(2000)
        self.usb_timer.timeout.connect(self._refresh_usb)
        QApplication.instance().installEventFilter(self)
        self.volume_filter = WindowsVolumeFilter(self._on_volume_event)
        QApplication.instance().installNativeEventFilter(self.volume_filter)
        self.service_events = ServiceEventServer(self)
        self.service_events.device_event.connect(self._on_service_event)
        self._show_locked()
        self.usb_timer.start()

    def eventFilter(self, obj, event):
        if self.vault and event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress):
            self.timer.start()
        return super().eventFilter(obj, event)

    def _password(self, title: str) -> str | None:
        value, ok = QInputDialog.getText(self, title, "Password:", QLineEdit.EchoMode.Password)
        return value if ok else None

    def _error(self, exc: Exception):
        QMessageBox.warning(self, "Safe Vault", str(exc))

    def _show_locked(self):
        shell = AuthShell(self)
        panel_layout = shell.content
        panel_layout.addWidget(Shield(54), alignment=Qt.AlignmentFlag.AlignHCenter)
        panel_layout.addSpacing(4)
        self.usb_status = label("Looking for a removable drive…", 14, MUTED)
        self.usb_status.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.usb_status.setWordWrap(True)
        panel_layout.addWidget(self.usb_status)
        drive_row = QHBoxLayout()
        self.drive_select = QComboBox()
        self.drive_select.currentIndexChanged.connect(self._select_usb)
        drive_row.addWidget(self.drive_select, 1)
        refresh = QPushButton("Refresh drives")
        refresh.setObjectName("outline")
        refresh.clicked.connect(self._refresh_usb)
        drive_row.addWidget(refresh)
        panel_layout.addLayout(drive_row)
        self.auth_pages = QStackedWidget()
        waiting = QWidget()
        waiting_layout = QVBoxLayout(waiting)
        waiting_layout.addWidget(label("Plug in a USB drive to continue.", 16, MUTED))
        self.auth_pages.addWidget(waiting)
        login = QWidget()
        login_layout = QVBoxLayout(login)
        login_layout.setContentsMargins(0, 0, 0, 0)
        login_layout.setSpacing(10)
        login_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        title = label("Unlock Vault", 28, bold=True)
        title.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        login_layout.addWidget(title)
        subtitle = label("Choose how you'd like to authenticate", 15, MUTED)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        login_layout.addWidget(subtitle)
        login_layout.addSpacing(6)
        trusted = QPushButton("▣  Device Binding\n     Trusted laptop — no passphrase needed")
        trusted.setObjectName("authDevice")
        trusted.clicked.connect(self.unlock_trusted_usb)
        login_layout.addWidget(trusted)
        self.login_passphrase_mode = QRadioButton("Passphrase  ·  Enter your vault password")
        self.login_passphrase_mode.setObjectName("authChoice")
        self.login_passphrase_mode.setChecked(True)
        self.login_passphrase_mode.clicked.connect(self._set_login_mode)
        login_layout.addWidget(self.login_passphrase_mode)
        self.login_recovery_mode = QRadioButton("Recovery Key  ·  Use your saved recovery key")
        self.login_recovery_mode.setObjectName("authChoice")
        self.login_recovery_mode.clicked.connect(self._set_login_mode)
        login_layout.addWidget(self.login_recovery_mode)
        self.login_credential_label = label("PASSPHRASE", 13, MUTED, True)
        login_layout.addWidget(self.login_credential_label)
        self.login_password = self._input("Enter your passphrase", secret=True)
        self.login_password.returnPressed.connect(self.unlock_selected_usb)
        login_layout.addWidget(self.login_password)
        self.login_error = label("", 13, "#ff6269")
        self.login_error.setWordWrap(True)
        self.login_error.hide()
        login_layout.addWidget(self.login_error)
        self.login_action = QPushButton("Unlock")
        self.login_action.setObjectName("primary")
        self.login_action.clicked.connect(self.unlock_selected_usb)
        login_layout.addWidget(self.login_action)
        forgot = QPushButton("Forgot Passphrase?")
        forgot.setObjectName("outline")
        forgot.clicked.connect(self.reset_selected_usb)
        login_layout.addWidget(forgot)
        self.auth_pages.addWidget(login)
        signup = QWidget()
        signup_layout = QVBoxLayout(signup)
        signup_layout.setContentsMargins(0, 0, 0, 0)
        signup_layout.setSpacing(10)
        signup_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        heading = label("Set up your vault", 28, bold=True)
        heading.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        signup_layout.addWidget(heading)
        subtitle = label("Your profile stays inside this encrypted vault. Existing USB files stay untouched.", 14, MUTED)
        subtitle.setWordWrap(True)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        signup_layout.addWidget(subtitle)
        signup_layout.addSpacing(8)
        self.signup_vault_name = self._input("My Vault")
        self.signup_vault_name.setText("My Vault")
        signup_layout.addWidget(label("Vault name *", 13, bold=True))
        signup_layout.addWidget(self.signup_vault_name)
        signup_layout.addWidget(label("ABOUT YOU", 13, MUTED, True))
        self.signup_photo = b""
        self.photo_preview = label("", 24, MUTED)
        self.photo_preview.setFixedSize(72, 72)
        self.photo_preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.photo_preview.setStyleSheet("background:#303d53;border-radius:36px;")
        self.photo_preview.setPixmap(make_icon("camera", 42).pixmap(42, 42))
        photo_row = QHBoxLayout()
        photo_row.addWidget(self.photo_preview)
        photo_button = QPushButton("Choose photo…")
        photo_button.setObjectName("outline")
        photo_button.clicked.connect(self.choose_profile_photo)
        photo_row.addWidget(photo_button)
        photo_row.addStretch()
        signup_layout.addLayout(photo_row)
        self.signup_name = self._input("Your name")
        self.signup_email = self._input("you@example.com (optional)")
        self.signup_phone = self._input("Contact number (optional)")
        self.signup_organization = self._input("Business / organisation (optional)")
        self.signup_password = self._input("Create master password (10–16 characters)", secret=True)
        self.signup_confirm = self._input("Confirm master password", secret=True)
        for title, field in (("Full name *", self.signup_name), ("Email", self.signup_email),
                             ("Contact number", self.signup_phone),
                             ("Business / organisation", self.signup_organization),
                             ("PASSPHRASE *", self.signup_password),
                             ("CONFIRM PASSPHRASE *", self.signup_confirm)):
            signup_layout.addWidget(label(title, 13, MUTED, True))
            signup_layout.addWidget(field)
        signup_button = QPushButton("Sign Up & Create Vault")
        signup_button.setObjectName("primary")
        signup_button.clicked.connect(self.setup_selected_usb)
        signup_layout.addWidget(signup_button)
        self.auth_pages.addWidget(signup)
        unavailable = QWidget()
        unavailable_layout = QVBoxLayout(unavailable)
        self.usb_unavailable = label("", 15, MUTED)
        self.usb_unavailable.setWordWrap(True)
        unavailable_layout.addWidget(self.usb_unavailable)
        choose = QPushButton("Choose Existing Vault Folder")
        choose.setObjectName("outline")
        choose.clicked.connect(self.open_container)
        unavailable_layout.addWidget(choose)
        self.auth_pages.addWidget(unavailable)
        panel_layout.addWidget(self.auth_pages)
        self.shell = shell
        self.setCentralWidget(shell)
        self._refresh_usb()

    @staticmethod
    def _input(placeholder: str, secret: bool = False) -> QLineEdit:
        field = QLineEdit()
        field.setPlaceholderText(placeholder)
        field.setMinimumHeight(44)
        if secret:
            field.setEchoMode(QLineEdit.EchoMode.Password)
        return field

    def _set_login_mode(self):
        recovery = self.login_recovery_mode.isChecked()
        self.login_password.clear()
        self.login_error.hide()
        self.login_credential_label.setText("RECOVERY KEY" if recovery else "PASSPHRASE")
        self.login_password.setPlaceholderText("Enter your saved recovery key" if recovery else "Enter your passphrase")

    def choose_profile_photo(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a profile photo", "", "Images (*.png *.jpg *.jpeg)")
        if not path:
            return
        try:
            if Path(path).stat().st_size > 256 * 1024:
                raise ContainerError("Choose a PNG or JPEG photo under 256 KB")
            data = Path(path).read_bytes()
            pixmap = QPixmap()
            if not pixmap.loadFromData(data) or not (data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff")):
                raise ContainerError("Choose a valid PNG or JPEG photo")
            self.signup_photo = data
            self.photo_preview.setPixmap(pixmap.scaled(48, 48, Qt.AspectRatioMode.KeepAspectRatio,
                                                      Qt.TransformationMode.SmoothTransformation))
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def _refresh_usb(self):
        if self.vault is not None or not hasattr(self, "drive_select"):
            return
        selected = self.drive_select.currentData()
        drives = removable_drives()
        self.drive_select.blockSignals(True)
        self.drive_select.clear()
        for drive in drives:
            self.drive_select.addItem(str(drive), str(drive))
        if selected is not None:
            index = self.drive_select.findData(selected)
            if index >= 0:
                self.drive_select.setCurrentIndex(index)
        self.drive_select.blockSignals(False)
        self._select_usb()

    def _select_usb(self):
        path = self.drive_select.currentData()
        self.selected_usb: DriveVault | None = inspect_drive(Path(path)) if path else None
        identity = (path, self.selected_usb.vaults if self.selected_usb else ())
        if identity != getattr(self, "_auth_drive_identity", None):
            self.login_password.clear()
            self.signup_password.clear()
            self.signup_confirm.clear()
            self._auth_drive_identity = identity
        if self.selected_usb is None:
            self.usb_status.setText("No removable USB drive detected. Connect one and press Refresh drives.")
            self._show_auth_page(0)
            return
        drive = self.selected_usb
        if len(drive.vaults) == 1:
            self.usb_status.setText(f"Existing vault found on {drive.drive}: {drive.vaults[0].name}")
            self._show_auth_page(1)
        elif drive.vaults:
            self.usb_status.setText(f"Multiple vault folders found on {drive.drive}")
            self.usb_unavailable.setText("Select the correct existing vault folder. Safe Vault will not create another account on this drive.")
            self._show_auth_page(3)
        elif drive.can_create:
            self.usb_status.setText(f"No vault found on {drive.drive}. Ready for first-time setup.")
            self._show_auth_page(2)
        else:
            self.usb_status.setText(f"Cannot safely set up {drive.drive}")
            self.usb_unavailable.setText("The drive could not be fully checked or a SafeVault folder already exists. No files were changed.")
            self._show_auth_page(3)

    def _show_auth_page(self, index: int):
        self.auth_pages.setCurrentIndex(index)
        self.auth_pages.setFixedHeight(self.auth_pages.currentWidget().sizeHint().height() + 8)

    def _show_open(self):
        shell = Shell(self, connected=True)
        shell.brand_label.setText(self.vault.profile().get("vault_name", "Safe Vault"))
        shell.brand_label.setWordWrap(True)
        self.dashboard = Dashboard(lambda: shell.show_page("My Files"), self._open_file_in_list)
        shell.add_page("Dashboard", self.dashboard)
        files_page, files_layout = content_page()
        files_layout.addWidget(label("My Files", 28, bold=True))
        files_layout.addWidget(label("Manage encrypted files inside this vault", 16, MUTED))
        files_layout.addSpacing(23)
        actions = QHBoxLayout()
        for text, action in (("Import File", self.import_file), ("Export", self.export_file),
                             ("New Folder", self.new_folder), ("Rename", self.rename_file),
                             ("Move to Recycle Bin", self.trash_file)):
            button = QPushButton(text)
            button.setObjectName("primary" if text == "Import File" else "outline")
            button.clicked.connect(action)
            actions.addWidget(button)
        actions.addStretch()
        files_layout.addLayout(actions)
        files_layout.addSpacing(18)
        self.files = QListWidget()
        files_layout.addWidget(self.files, 1)
        files_layout.addSpacing(15)
        files_layout.addWidget(label("Recycle Bin", 20, bold=True))
        self.trash_items = QListWidget()
        self.trash_items.setMaximumHeight(145)
        files_layout.addWidget(self.trash_items)
        restore_trash = QPushButton("Restore Selected File")
        restore_trash.setObjectName("outline")
        restore_trash.clicked.connect(self.restore_trash_file)
        files_layout.addWidget(restore_trash)
        shell.add_page("My Files", files_page)

        versions_page, versions_layout = content_page()
        versions_layout.addWidget(label("Versions", 28, bold=True))
        versions_layout.addWidget(label("Saved versions for files in this vault", 16, MUTED))
        versions_layout.addSpacing(25)
        versions_card, version_layout = card()
        version_layout.addWidget(label("Select a saved version to restore", 16, bold=True))
        version_layout.addWidget(label("The current file remains in history after restore.", 13, MUTED))
        self.version_items = QListWidget()
        version_layout.addWidget(self.version_items)
        restore_version = QPushButton("Restore Selected Version")
        restore_version.setObjectName("outline")
        restore_version.clicked.connect(self.restore_selected_version)
        version_layout.addWidget(restore_version)
        versions_layout.addWidget(versions_card)
        versions_layout.addStretch()
        shell.add_page("Versions", versions_page)

        backup_page, backup_layout = content_page()
        backup_layout.addWidget(label("Backup & Recovery", 28, bold=True))
        backup_layout.addWidget(label("Create a verified encrypted backup", 16, MUTED))
        backup_layout.addSpacing(25)
        backup_card, backup_card_layout = card()
        backup_card_layout.addWidget(label("Manual backup", 20, bold=True))
        backup_card_layout.addWidget(label("Automatic scheduling is not configured in this prototype.", 14, MUTED))
        self.backup_page_status = label("No backup this session", 14, MUTED)
        backup_card_layout.addWidget(self.backup_page_status)
        backup_button = QPushButton("Create Backup")
        backup_button.setObjectName("primary")
        backup_button.clicked.connect(self.backup)
        backup_card_layout.addWidget(backup_button)
        verify_button = QPushButton("Verify Vault Integrity")
        verify_button.setObjectName("outline")
        verify_button.clicked.connect(self.verify_vault)
        backup_card_layout.addWidget(verify_button)
        restore_backup = QPushButton("Restore Backup to New Folder")
        restore_backup.setObjectName("outline")
        restore_backup.clicked.connect(self.restore_backup)
        backup_card_layout.addWidget(restore_backup)
        backup_layout.addWidget(backup_card)
        backup_layout.addStretch()
        shell.add_page("Backup & Recovery", backup_page)

        activity_page, activity_layout = content_page()
        activity_layout.addWidget(label("Activity Logs", 28, bold=True))
        activity_layout.addSpacing(25)
        activity_card, activity_card_layout = card()
        activity_card_layout.addWidget(label("Activity history is not available in this prototype.", 15, MUTED))
        activity_layout.addWidget(activity_card)
        activity_layout.addStretch()
        shell.add_page("Activity Logs", activity_page)

        settings_page, settings_layout = content_page()
        settings_layout.addWidget(label("Settings", 28, bold=True))
        settings_layout.addSpacing(25)
        settings_card, settings_card_layout = card()
        settings_card_layout.addWidget(label("Vault", 20, bold=True))
        self.settings_path = label(str(self.root), 13, MUTED)
        self.settings_path.setWordWrap(True)
        settings_card_layout.addWidget(self.settings_path)
        settings_card_layout.addWidget(label("Credentials", 20, bold=True))
        change_password = QPushButton("Change Passphrase")
        change_password.setObjectName("outline")
        change_password.clicked.connect(self.change_passphrase)
        settings_card_layout.addWidget(change_password)
        reset_password = QPushButton("Reset Forgotten Passphrase")
        reset_password.setObjectName("outline")
        reset_password.clicked.connect(self.reset_passphrase)
        settings_card_layout.addWidget(reset_password)
        rotate_recovery = QPushButton("Generate New Recovery Key")
        rotate_recovery.setObjectName("outline")
        rotate_recovery.clicked.connect(self.rotate_recovery_key)
        settings_card_layout.addWidget(rotate_recovery)
        settings_card_layout.addWidget(label("Trusted laptop", 20, bold=True))
        self.settings_host_status = label("Checking host registration", 14, MUTED)
        settings_card_layout.addWidget(self.settings_host_status)
        register_button = QPushButton("Register This Laptop")
        register_button.setObjectName("primary")
        register_button.clicked.connect(self.register_trusted_host)
        settings_card_layout.addWidget(register_button)
        revoke_button = QPushButton("Revoke Trusted Laptop")
        revoke_button.setObjectName("outline")
        revoke_button.clicked.connect(self.revoke_trusted_host)
        settings_card_layout.addWidget(revoke_button)
        lock_button = QPushButton("Lock Vault")
        lock_button.setObjectName("outline")
        lock_button.clicked.connect(self.lock)
        settings_card_layout.addWidget(lock_button)
        settings_layout.addWidget(settings_card)
        settings_layout.addStretch()
        shell.add_page("Settings", settings_page)
        shell.show_page("Dashboard")
        self.shell = shell
        self.setCentralWidget(shell)
        self._refresh()
        self.timer.start()
        self.device_timer.start()

    def _check_container(self):
        if self.auto_unlocked and running_service_pid() != self.auto_service_pid:
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "Trusted-host service stopped. Session locked.")
            return
        if self.guard is not None and not self.guard.check():
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "Container disconnected or changed. Session locked.")

    def _on_volume_event(self, action: str, drives: frozenset[str]):
        if self.vault is None:
            self._auth_drive_identity = None
            QTimer.singleShot(0, self._refresh_usb)
        for drive in self.arrivals.volume_event(action, drives):
            QTimer.singleShot(0, lambda selected=drive: self._try_auto_unlock(selected))
        if action != "removal" or self.root is None or self.vault is None:
            return
        drive = self.guard.root.drive if self.guard is not None else self.root.drive
        if len(drive) == 2 and drive[1] == ":" and drive[0].upper() in drives:
            # Invalidate the key before returning to Qt's message loop.
            self.vault.close()
            QTimer.singleShot(0, self._finish_volume_lock)

    def _on_service_event(self, action: str):
        if self.vault is None:
            QTimer.singleShot(0, self._refresh_usb)
        for drive in self.arrivals.service_event(action):
            QTimer.singleShot(0, lambda selected=drive: self._try_auto_unlock(selected))
        if action == "removal" and self.guard is not None:
            self._check_container()

    def _try_auto_unlock(self, drive: str):
        service_pid = running_service_pid()
        if self.vault is not None or not self.service_events.available or service_pid is None:
            return
        vault = None
        try:
            matches = [(binding, path) for binding in HostBindingStore().bindings()
                       if (path := binding.path_on_drive(drive)) is not None]
            if len(matches) != 1:
                return
            binding, path = matches[0]
            vault = Container._unlock_registered_host(path)
            if (vault.cid.hex() != binding.container_id or
                    vault.header["host"]["registration_id"] != binding.registration_id or
                    running_service_pid() != service_pid or not vault.guard.check()):
                vault.close()
                return
            self.vault, self.root, self.guard = vault, path, vault.guard
            self.auto_unlocked = True
            self.auto_service_pid = service_pid
            self._show_open()
        except Exception:
            if vault is not None:
                vault.close()
            if self.vault is vault and vault is not None:
                self.vault = self.root = self.guard = None
                self.auto_unlocked = False
                self.auto_service_pid = None
                self._show_locked()
            # A missing or damaged binding follows the ordinary password flow.
            return

    def _finish_volume_lock(self):
        if self.vault is not None:
            self.lock()
            QMessageBox.warning(self, "Safe Vault", "Container drive removed. Session locked.")

    def _refresh(self):
        manifest = self.vault._manifest()
        self.files.clear()
        for folder in sorted(manifest.get("folders", [])):
            self.files.addItem(folder + "/")
        for name in sorted(manifest["files"]):
            self.files.addItem(name)
        self.trash_items.clear()
        for item_id, name in sorted(self.vault.list_trash().items(), key=lambda pair: pair[1]):
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, item_id)
            self.trash_items.addItem(item)
        self.dashboard.update_data(self.root, manifest, self._last_backup_status,
                                   manifest.get("display_name"))
        self.shell.status_detail.setText(self.root.name)
        self.backup_page_status.setText(self._last_backup_status or "No backup this session")
        host = self.vault.header.get("host")
        if isinstance(host, dict):
            try:
                bound = any(binding.container_id == self.vault.cid.hex() and
                            binding.registration_id == host.get("registration_id")
                            for binding in HostBindingStore().bindings(strict=True))
                self.settings_host_status.setText(
                    ("Ready for automatic unlock on reconnect" if running_service_pid() is not None
                     else "Registered; device service is not running") if bound else
                    "Registered in vault; local USB binding is missing")
            except (ContainerError, OSError):
                self.settings_host_status.setText("Local host binding is unavailable")
        else:
            self.settings_host_status.setText("This laptop is not registered")
        self.version_items.clear()
        for name, entry in sorted(manifest["files"].items()):
            for index, version in enumerate(entry.get("history", [])):
                item = QListWidgetItem(f"{name}  ·  Saved version {index + 1}  ·  {version['size']} bytes")
                item.setData(Qt.ItemDataRole.UserRole, (name, index))
                self.version_items.addItem(item)
        if not self.version_items.count():
            self.version_items.addItem("No saved versions yet. Import a file again under the same name to create one.")

    def _open_file_in_list(self, name: str):
        self.shell.show_page("My Files")
        matches = self.files.findItems(name, Qt.MatchFlag.MatchExactly)
        if matches:
            self.files.setCurrentItem(matches[0])

    def _recovery_key(self) -> str | None:
        value, ok = QInputDialog.getText(self, "Safe Vault recovery key", "Recovery key:",
                                         QLineEdit.EchoMode.Password)
        return value if ok else None

    def _new_passphrase(self) -> str | None:
        new = self._password("New passphrase (10–16 characters)")
        if new is None:
            return None
        confirmation = self._password("Confirm new passphrase")
        if confirmation is None:
            return None
        if new != confirmation:
            self._error(ContainerError("Passphrases do not match"))
            return None
        return new

    def _reset_with_recovery(self, root: Path) -> Container | None:
        """Reset the password at root and return a new unlocked session."""
        recovery = self._recovery_key()
        if recovery is None:
            return None
        vault = None
        try:
            # Reject a wrong key before asking for a new passphrase, without
            # leaving a session open while the dialogs are showing.
            Container.unlock(root, recovery=recovery).close()
            new = self._new_passphrase()
            if new is None:
                return None
            vault = Container.unlock(root, recovery=recovery)
            vault.reset_password(recovery, new)
            return vault
        except (ContainerError, OSError) as exc:
            if vault is not None:
                vault.close()
            self._error(exc)
            return None

    def _show_reset_done(self):
        QMessageBox.information(
            self, "Safe Vault",
            "Passphrase reset. Use the new passphrase at next unlock. Your recovery key still works. "
            "Backups made before this reset still need the old passphrase to restore.")

    def reset_passphrase(self):
        """Reset from Settings, keeping the present session open."""
        session = self.vault
        updated = self._reset_with_recovery(self.root)
        if updated is None:
            return
        # A backup compares the session's header with the one on disk.
        if not session.closed:
            session.header = dict(updated.header)
        updated.close()
        self._show_reset_done()

    def reset_selected_usb(self):
        """Reset from the login screen, then open the vault."""
        drive = self.selected_usb
        if drive is None or len(drive.vaults) != 1:
            self._refresh_usb()
            return
        vault = self._reset_with_recovery(drive.vaults[0])
        if vault is None:
            return
        if self.vault is not None:
            # Trusted-laptop unlock opened a session while the dialogs were showing.
            if not self.vault.closed and self.vault.cid == vault.cid:
                self.vault.header = dict(vault.header)
            vault.close()
        else:
            self.vault, self.root, self.guard = vault, vault.root, vault.guard
            self._show_open()
        self._show_reset_done()

    def change_passphrase(self):
        current = self._password("Current passphrase")
        if current is None:
            return
        new = self._new_passphrase()
        if new is None:
            return
        try:
            self.vault.change_password(current, new)
            QMessageBox.information(self, "Safe Vault", "Passphrase changed. Use the new passphrase at next unlock.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def rotate_recovery_key(self):
        password = self._password("Confirm current passphrase")
        if password is None:
            return
        answer = QMessageBox.question(
            self, "Generate new recovery key",
            "Generate a new recovery key? The old key will stop working for the current vault state. Save the new key outside the USB drive.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            recovery = self.vault.regenerate_recovery(password)
            box = QMessageBox(self)
            box.setWindowTitle("Save your new recovery key")
            box.setText("Save this recovery key outside the USB drive. It will not be shown again:")
            box.setInformativeText(recovery)
            box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.setStandardButtons(QMessageBox.StandardButton.Ok)
            box.exec()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def register_trusted_host(self):
        try:
            location = self.root.resolve(strict=True)
            if not location.drive or removable_volume_guid(location.drive[0]) is None:
                raise ContainerError("Trusted laptop registration requires a removable USB vault")
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        password = self._password("Confirm current password")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            self.vault.register_host(password, recovery)
            HostBindingStore().save(binding_for(self.vault))
            self._refresh()
            QMessageBox.information(self, "Safe Vault", "This laptop is registered. Reconnect the USB vault while Safe Vault is open to test automatic unlock.")
        except (ContainerError, OSError) as exc:
            self._refresh()
            self._error(exc)

    def revoke_trusted_host(self):
        password = self._password("Confirm current password")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            revoked = self.vault.revoke_host(password, recovery)
            self._refresh()
            QMessageBox.information(self, "Safe Vault", "Trusted laptop revoked; encrypted files are preserved." if revoked else "Credentials verified; no trusted laptop is registered.")
        except (ContainerError, OSError) as exc:
            self._refresh()
            self._error(exc)

    def setup_selected_usb(self):
        drive = self.selected_usb
        if drive is None:
            return
        current = inspect_drive(drive.drive)
        if current.vaults or not current.can_create:
            self._refresh_usb()
            self._error(ContainerError("This USB is no longer ready for first-time setup"))
            return
        name = self.signup_name.text().strip()
        vault_name = self.signup_vault_name.text().strip()
        password = self.signup_password.text()
        confirmation = self.signup_confirm.text()
        if not name or not vault_name or len(name) > 80 or len(vault_name) > 80:
            self._error(ContainerError("Enter a vault name and your full name (up to 80 characters each)"))
            return
        if password != confirmation:
            self._error(ContainerError("Passwords do not match"))
            return
        target = current.drive / "SafeVault"
        answer = QMessageBox.question(
            self, "Set up Safe Vault",
            f"Create an encrypted vault in {target}? Existing USB files will not be formatted or changed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        vault = None
        try:
            vault, recovery = Container.create(target, password)
            self.vault, self.root, self.guard = vault, target, vault.guard
            self.signup_password.clear()
            self.signup_confirm.clear()
            box = QMessageBox(self)
            box.setWindowTitle("Save your recovery key")
            box.setText("Save this recovery key outside the USB drive. You will need it if you forget your password:")
            box.setInformativeText(recovery)
            box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.setStandardButtons(QMessageBox.StandardButton.Ok)
            box.exec()
            try:
                vault.set_profile(name, vault_name, self.signup_email.text(),
                                  self.signup_phone.text(), self.signup_organization.text(),
                                  base64.b64encode(self.signup_photo).decode("ascii"))
            except (ContainerError, OSError) as exc:
                QMessageBox.warning(self, "Safe Vault", f"Vault created, but your name could not be saved: {exc}")
            try:
                vault.register_host(password, recovery)
                HostBindingStore().save(binding_for(vault))
            except (ContainerError, OSError) as exc:
                QMessageBox.warning(self, "Safe Vault", f"Vault created, but automatic unlock setup was incomplete: {exc}. You can retry from Settings.")
            self._show_open()
        except (ContainerError, OSError) as exc:
            if vault is not None and self.vault is None:
                vault.close()
            self._error(exc)
            self._refresh_usb()

    def unlock_selected_usb(self):
        drive = self.selected_usb
        if drive is None or len(drive.vaults) != 1:
            self._refresh_usb()
            return
        credential = self.login_password.text()
        self.login_password.clear()
        if not credential:
            self.login_error.setText("Enter your recovery key" if self.login_recovery_mode.isChecked()
                                     else "Enter your passphrase")
            self.login_error.show()
            return
        try:
            vault = (Container.unlock(drive.vaults[0], recovery=credential)
                     if self.login_recovery_mode.isChecked() else
                     Container.unlock(drive.vaults[0], password=credential))
            self.vault, self.root, self.guard = vault, vault.root, vault.guard
            self._show_open()
        except (ContainerError, OSError) as exc:
            self.login_error.setText(str(exc))
            self.login_error.show()

    def unlock_trusted_usb(self):
        drive = self.selected_usb
        service_pid = running_service_pid()
        if drive is None or len(drive.vaults) != 1 or service_pid is None or not self.service_events.available:
            self._error(ContainerError("Trusted-device unlock needs one detected vault and the running device service"))
            return
        vault = None
        try:
            matches = [(binding, path) for binding in HostBindingStore().bindings(strict=True)
                       if (path := binding.path_on_drive(drive.drive.drive[0])) == drive.vaults[0]]
            if len(matches) != 1:
                raise ContainerError("This USB is not registered to this laptop")
            binding, path = matches[0]
            vault = Container._unlock_registered_host(path)
            if (vault.cid.hex() != binding.container_id or
                    vault.header["host"]["registration_id"] != binding.registration_id or
                    running_service_pid() != service_pid or not vault.guard.check()):
                raise ContainerError("Trusted-device proof could not be verified")
            self.vault, self.root, self.guard = vault, path, vault.guard
            self.auto_unlocked = True
            self.auto_service_pid = service_pid
            self._show_open()
        except (ContainerError, OSError, KeyError) as exc:
            if vault is not None and self.vault is None:
                vault.close()
            self._error(exc)

    def recover_selected_usb(self):
        drive = self.selected_usb
        if drive is None or len(drive.vaults) != 1:
            self._refresh_usb()
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            vault = Container.unlock(drive.vaults[0], recovery=recovery)
            self.vault, self.root, self.guard = vault, vault.root, vault.guard
            self._show_open()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def create_container(self):
        root = QFileDialog.getExistingDirectory(self, "Choose an empty container folder")
        if not root:
            return
        password = self._password("Create password (10–16 characters)")
        if password is None:
            return
        confirmation = self._password("Confirm password")
        if confirmation is None:
            return
        if password != confirmation:
            self._error(ContainerError("Passwords do not match"))
            return
        try:
            vault, recovery = Container.create(root, password)
            self.vault, self.root = vault, Path(root)
            self.guard = vault.guard
            box = QMessageBox(self)
            box.setWindowTitle("Save your recovery key")
            box.setText("Save this key securely. It will not be shown again in this state:")
            box.setInformativeText(recovery)
            box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.setStandardButtons(QMessageBox.StandardButton.Ok)
            box.exec()
            self._show_open()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def open_container(self):
        drive = self.selected_usb
        if drive is None:
            self._error(ContainerError("Connect and select a USB drive first"))
            return
        root = QFileDialog.getExistingDirectory(self, "Choose a vault folder on this USB", str(drive.drive))
        if not root:
            return
        try:
            if not Path(root).resolve(strict=True).is_relative_to(drive.drive.resolve(strict=True)):
                raise ContainerError("Choose a vault folder on the selected USB drive")
        except (ContainerError, OSError) as exc:
            self._error(exc)
            return
        password = self._password("Unlock container")
        if password is None:
            return
        try:
            self.vault = Container.unlock(root, password=password)
            self.root = Path(root)
            self.guard = self.vault.guard
            self._show_open()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def _selected_file(self) -> str | None:
        item = self.files.currentItem()
        if item is None or item.text().endswith("/"):
            self._error(ContainerError("Select a file"))
            return None
        return item.text()

    def import_file(self):
        source, _ = QFileDialog.getOpenFileName(self, "Choose a file to import")
        if source:
            name, ok = QInputDialog.getText(self, "Container path", "Name or folder/name:", text=Path(source).name)
            if ok:
                try:
                    self.vault.import_file(source, name)
                    self._refresh()
                except (ContainerError, OSError) as exc:
                    self._error(exc)

    def export_file(self):
        name = self._selected_file()
        if name is None:
            return
        destination, _ = QFileDialog.getSaveFileName(self, "Export file", Path(name).name)
        if not destination:
            return
        password = self._password("Confirm export with current password")
        if password is None:
            return
        checked = None
        try:
            checked = Container.unlock(self.root, password=password)
            if not hmac.compare_digest(checked.mek, self.vault.mek):
                raise ContainerError("Wrong current password")
            self.vault.read_file(name, destination)
            QMessageBox.information(self, "Safe Vault", "Export completed")
        except ContainerError as exc:
            self._error(exc)
        finally:
            if checked is not None:
                checked.close()

    def new_folder(self):
        name, ok = QInputDialog.getText(self, "New folder", "Folder path:")
        if ok:
            try:
                self.vault.create_folder(name)
                self._refresh()
            except ContainerError as exc:
                self._error(exc)

    def rename_file(self):
        name = self._selected_file()
        if name is None:
            return
        new_name, ok = QInputDialog.getText(self, "Rename file", "New vault path:", text=name)
        if ok and new_name != name:
            try:
                self.vault.rename_file(name, new_name)
                self._refresh()
            except (ContainerError, OSError) as exc:
                self._error(exc)

    def trash_file(self):
        name = self._selected_file()
        if name is None:
            return
        try:
            self.vault.move_to_trash(name)
            self._refresh()
        except ContainerError as exc:
            self._error(exc)

    def restore_trash_file(self):
        item = self.trash_items.currentItem()
        item_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not item_id:
            self._error(ContainerError("Select a file in Recycle Bin"))
            return
        try:
            self.vault.restore_from_trash(item_id)
            self._refresh()
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def restore_selected_version(self):
        item = self.version_items.currentItem()
        selected = item.data(Qt.ItemDataRole.UserRole) if item else None
        if selected is None:
            self._error(ContainerError("Select a saved version"))
            return
        name, index = selected
        answer = QMessageBox.question(
            self, "Restore saved version", f"Restore saved version {index + 1} of {name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.vault.restore_version(name, index)
            self._refresh()
            QMessageBox.information(self, "Safe Vault", f"Restored {name}. The previous current version remains saved.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def backup(self):
        destination = QFileDialog.getExistingDirectory(self, "Choose a backup destination parent")
        if destination:
            path = Path(destination) / (self.root.name + ".backup")
            try:
                self.vault.create_backup(path)
                self._last_backup_status = "Today, " + datetime.now().strftime("%I:%M %p").lstrip("0")
                self._refresh()
                QMessageBox.information(self, "Safe Vault", f"Verified backup created at {path}")
            except (ContainerError, OSError) as exc:
                self._error(exc)

    def verify_vault(self):
        try:
            self.vault.verify()
            QMessageBox.information(self, "Safe Vault", "All current, saved, and recycled file data verified.")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def restore_backup(self):
        backup = QFileDialog.getExistingDirectory(self, "Choose an encrypted backup folder")
        if not backup:
            return
        parent = QFileDialog.getExistingDirectory(self, "Choose a destination parent for the restored vault")
        if not parent:
            return
        destination = Path(parent) / (Path(backup).name + ".restored")
        if destination.exists():
            self._error(ContainerError(f"Restore folder already exists: {destination}"))
            return
        password = self._password("Backup password")
        if password is None:
            return
        recovery = self._recovery_key()
        if recovery is None:
            return
        try:
            Container.restore_backup(backup, destination, password, recovery)
            QMessageBox.information(self, "Safe Vault", f"Verified backup restored to {destination}")
        except (ContainerError, OSError) as exc:
            self._error(exc)

    def lock(self):
        self.timer.stop()
        self.device_timer.stop()
        if self.vault is not None:
            self.vault.close()
        self.vault = None
        self.root = None
        self.guard = None
        self.auto_unlocked = False
        self.auto_service_pid = None
        self._last_backup_status = None
        self._show_locked()

    def closeEvent(self, event):
        self.timer.stop()
        self.device_timer.stop()
        self.usb_timer.stop()
        if self.vault is not None:
            self.vault.close()
            self.vault = None
        self.service_events.close()
        app = QApplication.instance()
        if app is not None:
            app.removeNativeEventFilter(self.volume_filter)
            app.removeEventFilter(self)
        super().closeEvent(event)


def main() -> int:
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SafeVault.Prototype")
    app = QApplication(sys.argv)
    icon_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    icon = QIcon(str(icon_root / "assets" / "safe_vault.ico"))
    app.setWindowIcon(icon)
    window = VaultWindow()
    window.setWindowIcon(icon)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
