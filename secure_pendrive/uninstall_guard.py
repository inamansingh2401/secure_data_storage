"""Interactive credential gate for the development Windows uninstaller.

The signed-in user's local bindings locate registered vaults. No password or
recovery key is passed through a command line, pipe, or temporary file.
"""

from __future__ import annotations

import string
import sys
from pathlib import Path

from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox, QFormLayout,
                               QLabel, QLineEdit, QMessageBox, QVBoxLayout)

from .dashboard_ui import STYLE
from .engine import Container, ContainerError
from .host_binding import HostBinding, HostBindingStore
from .host_secret import HostSecretStore


def _mounted_path(binding: HostBinding) -> Path:
    matches = [path for letter in string.ascii_uppercase
               if (path := binding.path_on_drive(letter)) is not None]
    if len(matches) != 1:
        raise ContainerError("Reconnect the registered pendrive before uninstalling")
    return matches[0]


def revoke_bound_host(binding: HostBinding, path: Path, password: str, recovery: str) -> None:
    vault = Container.unlock(path, password=password)
    try:
        host = vault.header.get("host")
        if (vault.cid.hex() != binding.container_id or not isinstance(host, dict) or
                host.get("registration_id") != binding.registration_id):
            raise ContainerError("This vault does not match the saved trusted-host binding")
        if not vault.revoke_host(password, recovery):
            raise ContainerError("The trusted-host registration changed")
    finally:
        vault.close()


class _CredentialDialog(QDialog):
    def __init__(self, binding: HostBinding, path: Path):
        super().__init__()
        self.binding, self.path = binding, path
        self.setWindowTitle("Safe Vault uninstall")
        self.setStyleSheet(STYLE)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"To uninstall, revoke the trusted host for:\n{path}\n"
                                "Encrypted files on the pendrive will be kept."))
        form = QFormLayout()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.recovery = QLineEdit()
        self.recovery.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Current passphrase:", self.password)
        form.addRow("Recovery key:", self.recovery)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._verify)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _verify(self) -> None:
        password, recovery = self.password.text(), self.recovery.text()
        try:
            revoke_bound_host(self.binding, self.path, password, recovery)
        except (ContainerError, OSError) as exc:
            QMessageBox.warning(self, "Safe Vault", str(exc))
        else:
            self.accept()
        finally:
            self.password.clear()
            self.recovery.clear()


def authorize_uninstall(*, noninteractive: bool = False) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    try:
        bindings = HostBindingStore().bindings(strict=True)
        secrets = HostSecretStore().root
        if secrets.is_symlink():
            raise ContainerError("Trusted-host secret directory is a link")
        if secrets.exists() and not secrets.is_dir():
            raise ContainerError("Trusted-host secret directory is damaged")
        secret_files = set(secrets.glob("*.dpapi")) if secrets.is_dir() else set()
        expected = {secrets / f"{binding.container_id}-{binding.registration_id}.dpapi"
                    for binding in bindings}
        if secret_files - expected:
            raise ContainerError("Orphaned trusted-host credentials require manual cleanup")
        if noninteractive and bindings:
            return 1
        for binding in bindings:
            path = _mounted_path(binding)
            if _CredentialDialog(binding, path).exec() != QDialog.DialogCode.Accepted:
                return 1
        return 0
    except (ContainerError, OSError) as exc:
        if not noninteractive:
            QMessageBox.warning(None, "Safe Vault uninstall", str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(authorize_uninstall())
