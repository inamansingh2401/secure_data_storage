import sys

import pytest

from secure_pendrive.host_binding import HostBinding, HostBindingStore
from secure_pendrive.uninstall_guard import _CredentialDialog, authorize_uninstall
from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name


@pytest.mark.skipif(sys.platform != "win32", reason="Windows uninstaller only")
def test_silent_uninstall_rejects_registered_or_damaged_host(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    store = HostBindingStore()
    assert authorize_uninstall(noninteractive=True) == 0
    store.save(HostBinding.parse({
        "version": 1, "container_id": "a" * 32, "registration_id": "b" * 32,
        "volume_guid": "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\",
        "parts": ["vault"],
    }))
    assert authorize_uninstall(noninteractive=True) == 1
    (store.root / ("a" * 32 + ".json")).write_text("broken")
    assert authorize_uninstall(noninteractive=True) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows uninstaller only")
def test_silent_uninstall_rejects_damaged_secret_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    secret_path = HostSecretStore().root
    secret_path.parent.mkdir(parents=True)
    secret_path.write_text("not a directory")
    assert authorize_uninstall(noninteractive=True) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows uninstaller only")
def test_uninstall_dialog_requires_both_credentials(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    app = QApplication.instance() or QApplication([])
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    registration = vault.register_host("correct horse", recovery)
    binding = HostBinding.parse({
        "version": 1, "container_id": vault.cid.hex(),
        "registration_id": registration["registration_id"],
        "volume_guid": "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\",
        "parts": ["vault"],
    })
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warnings.append(args))
    dialog = _CredentialDialog(binding, vault.root)
    try:
        dialog.password.setText("correct horse")
        dialog.recovery.setText("wrong")
        dialog._verify()
        assert dialog.result() != QDialog.DialogCode.Accepted
        check = Container.unlock(vault.root, password="correct horse")
        assert "host" in check.header
        check.close()
        assert warnings
        dialog.password.setText("correct horse")
        dialog.recovery.setText(recovery)
        dialog._verify()
        assert dialog.result() == QDialog.DialogCode.Accepted
        check = Container.unlock(vault.root, password="correct horse")
        assert "host" not in check.header
        check.close()
    finally:
        dialog.close()
        vault.close()
        registration_id = bytes.fromhex(registration["registration_id"])
        HostSecretStore().delete(vault.cid, registration_id)
        try:
            CngSigningKey(key_name(vault.cid, registration_id)).delete()
        except ContainerError:
            pass
