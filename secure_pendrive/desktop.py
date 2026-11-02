"""Early Windows desktop shell for the experimental encrypted container."""

from __future__ import annotations

import hmac
import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QHBoxLayout, QInputDialog, QLineEdit,
    QListWidget, QMainWindow, QMessageBox, QPushButton, QStackedWidget,
)

from .engine import Container, ContainerError
from .arrival import ArrivalCorrelation
from .device_events import WindowsVolumeFilter
from .dashboard_ui import Dashboard, Shell, card, content_page, label, MUTED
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
        shell = Shell(self, connected=False)
        page, layout = content_page()
        layout.addWidget(label("Safe Vault", 36, bold=True))
        layout.addWidget(label("Connect your USB drive to set up or unlock your vault", 17, MUTED))
        layout.addSpacing(32)
        panel, panel_layout = card()
        panel_layout.addWidget(label("USB drive", 22, bold=True))
        self.usb_status = label("Looking for a removable drive…", 14, MUTED)
        panel_layout.addWidget(self.usb_status)
        panel_layout.addSpacing(14)
        drive_row = QHBoxLayout()
        self.drive_select = QComboBox()
        self.drive_select.currentIndexChanged.connect(self._select_usb)
        drive_row.addWidget(self.drive_select, 1)
        refresh = QPushButton("Refresh drives")
        refresh.setObjectName("outline")
        refresh.clicked.connect(self._refresh_usb)
        drive_row.addWidget(refresh)
        panel_layout.addLayout(drive_row)
        panel_layout.addSpacing(18)
        self.auth_pages = QStackedWidget()
        waiting, waiting_layout = card()
        waiting_layout.addWidget(label("Plug in a USB drive to continue.", 16, MUTED))
        self.auth_pages.addWidget(waiting)
        login, login_layout = card()
        login_layout.addWidget(label("Log in to Safe Vault", 23, bold=True))
        login_layout.addWidget(label("This USB already has a Safe Vault. Enter its password to unlock.", 14, MUTED))
        self.login_password = self._input("Master password", secret=True)
        self.login_password.returnPressed.connect(self.unlock_selected_usb)
        login_layout.addWidget(self.login_password)
        unlock = QPushButton("Log In & Unlock")
        unlock.setObjectName("primary")
        unlock.clicked.connect(self.unlock_selected_usb)
        login_layout.addWidget(unlock)
        recover = QPushButton("Unlock with recovery key")
        recover.setObjectName("outline")
        recover.clicked.connect(self.recover_selected_usb)
        login_layout.addWidget(recover)
        self.auth_pages.addWidget(login)
        signup, signup_layout = card()
        signup_layout.addWidget(label("Sign up on this USB", 23, bold=True))
        signup_layout.addWidget(label("No vault was found at the USB root or in its first folder level. Other files will be left untouched.", 14, MUTED))
        self.signup_name = self._input("Your name")
        self.signup_password = self._input("Create master password (10–16 characters)", secret=True)
        self.signup_confirm = self._input("Confirm master password", secret=True)
        for field in (self.signup_name, self.signup_password, self.signup_confirm):
            signup_layout.addWidget(field)
        signup_button = QPushButton("Sign Up & Create Vault")
        signup_button.setObjectName("primary")
        signup_button.clicked.connect(self.setup_selected_usb)
        signup_layout.addWidget(signup_button)
        self.auth_pages.addWidget(signup)
        unavailable, unavailable_layout = card()
        self.usb_unavailable = label("", 15, MUTED)
        self.usb_unavailable.setWordWrap(True)
        unavailable_layout.addWidget(self.usb_unavailable)
        choose = QPushButton("Choose Existing Vault Folder")
        choose.setObjectName("outline")
        choose.clicked.connect(self.open_container)
        unavailable_layout.addWidget(choose)
        self.auth_pages.addWidget(unavailable)
        panel_layout.addWidget(self.auth_pages)
        layout.addWidget(panel)
        layout.addStretch()
        shell.add_page("Dashboard", page)
        for title in (name for _, name in shell.NAV if name != "Dashboard"):
            shell.nav_buttons[title].setEnabled(False)
        shell.show_page("Dashboard")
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
            self.auth_pages.setCurrentIndex(0)
            return
        drive = self.selected_usb
        if len(drive.vaults) == 1:
            self.usb_status.setText(f"Existing vault found on {drive.drive}: {drive.vaults[0].name}")
            self.auth_pages.setCurrentIndex(1)
        elif drive.vaults:
            self.usb_status.setText(f"Multiple vault folders found on {drive.drive}")
            self.usb_unavailable.setText("Select the correct existing vault folder. Safe Vault will not create another account on this drive.")
            self.auth_pages.setCurrentIndex(3)
        elif drive.can_create:
            self.usb_status.setText(f"No vault found on {drive.drive}. Ready for first-time setup.")
            self.auth_pages.setCurrentIndex(2)
        else:
            self.usb_status.setText(f"Cannot safely set up {drive.drive}")
            self.usb_unavailable.setText("The drive could not be fully checked or its SafeVault folder already contains other files. No files were changed.")
            self.auth_pages.setCurrentIndex(3)

    def _show_open(self):
        shell = Shell(self, connected=True)
        self.dashboard = Dashboard(lambda: shell.show_page("My Files"), self._open_file_in_list)
        shell.add_page("Dashboard", self.dashboard)
        files_page, files_layout = content_page()
        files_layout.addWidget(label("My Files", 28, bold=True))
        files_layout.addWidget(label("Manage encrypted files inside this vault", 16, MUTED))
        files_layout.addSpacing(23)
        actions = QHBoxLayout()
        for text, action in (("Import File", self.import_file), ("Export", self.export_file),
                             ("New Folder", self.new_folder), ("Move to Recycle Bin", self.trash_file)):
            button = QPushButton(text)
            button.setObjectName("primary" if text == "Import File" else "outline")
            button.clicked.connect(action)
            actions.addWidget(button)
        actions.addStretch()
        files_layout.addLayout(actions)
        files_layout.addSpacing(18)
        self.files = QListWidget()
        files_layout.addWidget(self.files, 1)
        shell.add_page("My Files", files_page)

        versions_page, versions_layout = content_page()
        versions_layout.addWidget(label("Versions", 28, bold=True))
        versions_layout.addWidget(label("Saved versions for files in this vault", 16, MUTED))
        versions_layout.addSpacing(25)
        versions_card, self.version_rows = card()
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
        while self.version_rows.count():
            item = self.version_rows.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if not manifest["files"]:
            self.version_rows.addWidget(label("No files or saved versions yet.", 14, MUTED))
        else:
            for name, entry in sorted(manifest["files"].items()):
                count = len(entry.get("history", [])) + 1
                self.version_rows.addWidget(label(f"{name}   ·   {count} version{'s' if count != 1 else ''}", 14))

    def _open_file_in_list(self, name: str):
        self.shell.show_page("My Files")
        matches = self.files.findItems(name, Qt.MatchFlag.MatchExactly)
        if matches:
            self.files.setCurrentItem(matches[0])

    def _recovery_key(self) -> str | None:
        value, ok = QInputDialog.getText(self, "Safe Vault recovery key", "Recovery key:",
                                         QLineEdit.EchoMode.Password)
        return value if ok else None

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
        password = self.signup_password.text()
        confirmation = self.signup_confirm.text()
        if not name or len(name) > 80:
            self._error(ContainerError("Enter your name (up to 80 characters)"))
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
                vault.set_display_name(name)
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
        password = self.login_password.text()
        self.login_password.clear()
        if not password:
            self._error(ContainerError("Enter the vault password"))
            return
        try:
            vault = Container.unlock(drive.vaults[0], password=password)
            self.vault, self.root, self.guard = vault, vault.root, vault.guard
            self._show_open()
        except (ContainerError, OSError) as exc:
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
        root = QFileDialog.getExistingDirectory(self, "Choose a container folder")
        if not root:
            return
        password = self._password("Unlock container")
        if password is None:
            return
        try:
            self.vault = Container.unlock(root, password=password)
            self.root = Path(root)
            self.guard = self.vault.guard
            self._show_open()
        except ContainerError as exc:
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

    def trash_file(self):
        name = self._selected_file()
        if name is None:
            return
        try:
            self.vault.move_to_trash(name)
            self._refresh()
        except ContainerError as exc:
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


def main() -> int:
    app = QApplication(sys.argv)
    window = VaultWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
