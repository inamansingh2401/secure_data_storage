import sys

import pytest

from secure_pendrive.usb_discovery import inspect_drive


def test_discovery_preserves_existing_drive_contents(tmp_path):
    (tmp_path / "photos").mkdir()
    (tmp_path / "photos" / "family.jpg").write_bytes(b"untouched")
    fresh = inspect_drive(tmp_path)
    assert fresh.vaults == ()
    assert fresh.can_create
    (tmp_path / "SafeVault").mkdir()
    (tmp_path / "SafeVault" / "other.txt").write_text("keep")
    assert not inspect_drive(tmp_path).can_create
    (tmp_path / "OldVault").mkdir()
    (tmp_path / "OldVault" / "header.json").write_text("damaged")
    assert inspect_drive(tmp_path).vaults == (tmp_path / "OldVault",)
    assert (tmp_path / "photos" / "family.jpg").read_bytes() == b"untouched"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_usb_setup_then_login(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "exec", lambda *args: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(Container, "register_host", lambda *args: {})
    monkeypatch.setattr(desktop, "binding_for", lambda *args: object())
    monkeypatch.setattr(desktop.HostBindingStore, "save", lambda *args: None)
    app = QApplication.instance() or QApplication([])
    window = desktop.VaultWindow()
    try:
        assert window.auth_pages.currentIndex() == 2
        window.signup_name.setText("Naman")
        window.signup_password.setText("correct horse")
        window.signup_confirm.setText("correct horse")
        window.setup_selected_usb()
        assert window.vault.display_name() == "Naman"
        assert window.dashboard.welcome.text() == "Welcome back, Naman!"
        window.lock()
        assert window.auth_pages.currentIndex() == 1
        window.login_password.setText("correct horse")
        window.unlock_selected_usb()
        assert window.vault.display_name() == "Naman"
    finally:
        window.lock()
        window.usb_timer.stop()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()
