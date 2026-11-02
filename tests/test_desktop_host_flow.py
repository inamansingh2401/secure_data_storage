import sys

import pytest


@pytest.mark.skipif(sys.platform != "win32", reason="Windows host registration only")
def test_dashboard_settings_registers_and_revokes_host(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

    from secure_pendrive import desktop, host_binding
    from secure_pendrive.engine import Container
    from secure_pendrive.host_binding import HostBindingStore

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    guid = "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\"
    monkeypatch.setattr(desktop, "removable_volume_guid", lambda _letter: guid)
    monkeypatch.setattr(host_binding, "removable_volume_guid", lambda _letter: guid)
    monkeypatch.setattr(desktop, "running_service_pid", lambda: 123)
    monkeypatch.setattr(QMessageBox, "information", lambda *args: None)
    app = QApplication.instance() or QApplication([])
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    window = desktop.VaultWindow()
    window.vault, window.root, window.guard = vault, vault.root, vault.guard
    monkeypatch.setattr(window, "_password", lambda _title: "correct horse")
    monkeypatch.setattr(window, "_recovery_key", lambda: recovery)
    try:
        window._show_open()
        window.shell.nav_buttons["Settings"].click()
        next(button for button in window.shell.findChildren(QPushButton)
             if button.text() == "Register This Laptop").click()
        assert len(HostBindingStore().bindings(strict=True)) == 1
        assert window.settings_host_status.text() == "Ready for automatic unlock on reconnect"
        next(button for button in window.shell.findChildren(QPushButton)
             if button.text() == "Revoke Trusted Laptop").click()
        assert HostBindingStore().bindings(strict=True) == []
        assert window.settings_host_status.text() == "This laptop is not registered"
    finally:
        window.lock()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()
