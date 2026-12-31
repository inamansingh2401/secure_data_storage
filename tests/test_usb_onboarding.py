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
    assert not inspect_drive(tmp_path).can_create
    (tmp_path / "SafeVault" / "other.txt").write_text("keep")
    assert not inspect_drive(tmp_path).can_create
    (tmp_path / "OldVault").mkdir()
    (tmp_path / "OldVault" / "header.json").write_text("damaged")
    assert inspect_drive(tmp_path).vaults == (tmp_path / "OldVault",)
    assert (tmp_path / "photos" / "family.jpg").read_bytes() == b"untouched"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_usb_setup_then_login(tmp_path, monkeypatch):
    from PySide6.QtGui import QImage
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QPushButton

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "exec", lambda *args: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: QMessageBox.StandardButton.Ok)
    shown_recovery = []
    original_informative = QMessageBox.setInformativeText
    def capture_recovery(box, value):
        shown_recovery.append(value)
        original_informative(box, value)
    monkeypatch.setattr(QMessageBox, "setInformativeText", capture_recovery)
    registered = []
    monkeypatch.setattr(Container, "register_host", lambda *args: registered.append(True))
    monkeypatch.setattr(desktop, "binding_for", lambda *args: object())
    monkeypatch.setattr(desktop.HostBindingStore, "save", lambda *args: None)
    app = QApplication.instance() or QApplication([])
    photo = tmp_path / "avatar.png"
    image = QImage(8, 8, QImage.Format.Format_RGB32)
    image.fill(0x2C9DFF)
    assert image.save(str(photo))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(photo), ""))
    window = desktop.VaultWindow()
    try:
        def click(text):
            next(button for button in window.shell.findChildren(QPushButton)
                 if button.text() == text).click()

        assert window.auth_pages.currentIndex() == 2
        click("Refresh drives")
        click("Choose photo…")
        assert window.signup_photo.startswith(b"\x89PNG")
        window.signup_vault_name.setText("My Space")
        window.signup_name.setText("Naman")
        window.signup_email.setText("naman@example.com")
        window.signup_password.setText("correct horse")
        window.signup_confirm.setText("correct horse")
        assert not window.signup_trust.isChecked()
        click("Create Vault")
        assert not registered
        assert window.vault.display_name() == "Naman"
        assert window.vault.profile()["vault_name"] == "My Space"
        assert window.vault.profile()["email"] == "naman@example.com"
        assert window.vault.profile()["photo"]
        assert len(shown_recovery) == 1
        recovered = Container.unlock(window.root, recovery=shown_recovery[0])
        assert recovered.mek == window.vault.mek
        recovered.close()
        assert window.shell.brand_label.text() == "My Space"
        assert window.dashboard.welcome.text() == "Welcome back, Naman!"
        window.lock()
        assert window.auth_pages.currentIndex() == 1
        next(button for button in window.shell.findChildren(QPushButton)
             if button.text().strip() == "Unlock with This Trusted Laptop").click()
        assert window.vault is None
        window.login_password.setText("wrong passphrase")
        click("Unlock")
        assert window.vault is None
        assert not window.login_error.isHidden()
        window.login_password.setText("correct horse")
        click("Unlock")
        assert window.vault.display_name() == "Naman"
    finally:
        window.lock()
        window.usb_timer.stop()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_existing_vault_picker_stays_on_selected_usb(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QPushButton

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    drive = tmp_path / "usb"
    drive.mkdir()
    (drive / "SafeVault").mkdir()
    (drive / "SafeVault" / "unrelated.txt").write_text("keep")
    vault, recovery = Container.create(drive / "archive" / "vault", "correct horse")
    vault.close()
    monkeypatch.setattr(desktop, "removable_drives", lambda: (drive,))
    chosen = [tmp_path / "elsewhere"]
    chosen[0].mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(chosen[0]))
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _parent, _title, message: warnings.append(message))
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.No)
    window = desktop.VaultWindow()
    try:
        assert window.auth_pages.currentIndex() == 3
        def choose_vault():
            next(button for button in window.shell.findChildren(QPushButton)
                 if button.text() == "Choose Existing Vault Folder").click()
        choose_vault()
        assert window.vault is None
        assert "selected USB" in warnings[-1]
        chosen[0] = drive / "SafeVault"
        choose_vault()
        assert "not a Safe Vault" in warnings[-1]
        chosen[0] = drive / "archive" / "vault"
        choose_vault()
        window._refresh_usb()  # the periodic poll keeps the hand-picked vault
        assert window.auth_pages.currentIndex() == 1
        window._rescan_usb()
        assert window.auth_pages.currentIndex() == 3
        choose_vault()
        # A forgotten passphrase must not strand a vault opened by hand.
        window.login_recovery_mode.click()
        window.login_password.setText(recovery)
        window.unlock_selected_usb()
        assert window.vault is not None
        assert window.opened_with_recovery
        assert window.root == chosen[0]
        assert (drive / "SafeVault" / "unrelated.txt").read_text() == "keep"
    finally:
        window.lock()
        window.usb_timer.stop()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()
