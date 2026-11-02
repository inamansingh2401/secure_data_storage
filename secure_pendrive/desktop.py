"""Early Windows desktop shell for the experimental encrypted container."""

from __future__ import annotations

import hmac
import sys
from pathlib import Path

from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QListWidget, QMainWindow, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from .engine import Container, ContainerError
from .arrival import ArrivalCorrelation
from .device_events import WindowsVolumeFilter
from .host_binding import HostBindingStore
from .session import SessionGuard
from .service_ipc import ServiceEventServer, running_service_pid


class VaultWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Pendrive V1 — Prototype")
        self.resize(760, 520)
        self.vault: Container | None = None
        self.root: Path | None = None
        self.guard: SessionGuard | None = None
        self.auto_unlocked = False
        self.auto_service_pid: int | None = None
        self.arrivals = ArrivalCorrelation()
        self.timer = QTimer(self)
        self.timer.setInterval(5 * 60 * 1000)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.lock)
        self.device_timer = QTimer(self)
        self.device_timer.setInterval(500)
        self.device_timer.timeout.connect(self._check_container)
        QApplication.instance().installEventFilter(self)
        self.volume_filter = WindowsVolumeFilter(self._on_volume_event)
        QApplication.instance().installNativeEventFilter(self.volume_filter)
        self.service_events = ServiceEventServer(self)
        self.service_events.device_event.connect(self._on_service_event)
        self._show_locked()

    def eventFilter(self, obj, event):
        if self.vault and event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress):
            self.timer.start()
        return super().eventFilter(obj, event)

    def _password(self, title: str) -> str | None:
        value, ok = QInputDialog.getText(self, title, "Password:", QLineEdit.EchoMode.Password)
        return value if ok else None

    def _error(self, exc: Exception):
        QMessageBox.warning(self, "Secure Pendrive", str(exc))

    def _show_locked(self):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.addWidget(QLabel("Secure Pendrive V1 — experimental desktop app"))
        layout.addWidget(QLabel("Do not use this prototype for valuable data."))
        for label, action in (("Create container", self.create_container), ("Open container", self.open_container)):
            button = QPushButton(label)
            button.clicked.connect(action)
            layout.addWidget(button)
        layout.addStretch()
        self.setCentralWidget(panel)

    def _show_open(self):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.addWidget(QLabel(f"Unlocked: {self.root}"))
        actions = QHBoxLayout()
        for label, action in (("Import", self.import_file), ("Export", self.export_file),
                              ("New folder", self.new_folder), ("Move to Recycle Bin", self.trash_file),
                              ("Backup", self.backup), ("Lock", self.lock)):
            button = QPushButton(label)
            button.clicked.connect(action)
            actions.addWidget(button)
        layout.addLayout(actions)
        self.files = QListWidget()
        layout.addWidget(self.files)
        self.setCentralWidget(panel)
        self._refresh()
        self.timer.start()
        self.device_timer.start()

    def _check_container(self):
        if self.auto_unlocked and running_service_pid() != self.auto_service_pid:
            self.lock()
            QMessageBox.warning(self, "Secure Pendrive", "Trusted-host service stopped. Session locked.")
            return
        if self.guard is not None and not self.guard.check():
            self.lock()
            QMessageBox.warning(self, "Secure Pendrive", "Container disconnected or changed. Session locked.")

    def _on_volume_event(self, action: str, drives: frozenset[str]):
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
            QMessageBox.warning(self, "Secure Pendrive", "Container drive removed. Session locked.")

    def _refresh(self):
        self.files.clear()
        for folder in self.vault.list_folders():
            self.files.addItem(folder + "/")
        for name in self.vault.list_files():
            self.files.addItem(name)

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
            QMessageBox.information(self, "Secure Pendrive", "Export completed")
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
                QMessageBox.information(self, "Secure Pendrive", f"Verified backup created at {path}")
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
        self._show_locked()


def main() -> int:
    app = QApplication(sys.argv)
    window = VaultWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
