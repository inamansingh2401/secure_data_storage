import sys

import pytest


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_dashboard_buttons_execute_storage_actions(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog, QMessageBox, QPushButton

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    messages = []
    monkeypatch.setattr(QMessageBox, "information", lambda _parent, title, body: messages.append((title, body)))
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _parent, _title, body: warnings.append(body))
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.StandardButton.Yes)
    source = tmp_path / "source.txt"
    source.write_text("encrypted round trip")
    destination = tmp_path / "exported.txt"
    backup_parent = tmp_path / "backups"
    backup_parent.mkdir()
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", lambda *args: ([str(source)], ""))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(destination), ""))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(backup_parent))

    def dialog_answer(_parent, title, _label, **_kwargs):
        return ("notes.txt" if title == "Import file" else "docs", True)

    monkeypatch.setattr(QInputDialog, "getText", dialog_answer)
    app = QApplication.instance() or QApplication([])
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    window = desktop.VaultWindow()
    window.vault, window.root, window.guard = vault, vault.root, vault.guard
    monkeypatch.setattr(window, "_password", lambda _title: "correct horse")

    def click(text):
        matches = [button for button in window.shell.findChildren(QPushButton)
                   if button.text() == text and button.isEnabled()]
        assert matches, f"Missing enabled button: {text}"
        matches[0].click()

    try:
        window._show_open()
        for page in ("My Files", "Versions", "Backup & Recovery", "Activity Logs", "Settings", "Dashboard"):
            window.shell.nav_buttons[page].click()
            assert window.shell.stack.currentWidget() is window.shell.pages[page]
        click("View All  →")
        assert window.shell.stack.currentWidget() is window.shell.pages["My Files"]
        click("Import Files")
        assert vault.list_files() == ["notes.txt"]
        click("New Folder")
        assert vault.list_folders() == ["docs"]
        window.shell.show_page("Dashboard")
        click("notes.txt")
        assert window.files.currentItem().text() == "notes.txt"
        window.shell.show_page("Dashboard")
        click("•••")
        assert window.files.currentItem().text() == "notes.txt"
        click("Export")
        assert destination.read_text() == "encrypted round trip"
        click("Create Backup")
        assert (backup_parent / "vault.backup" / "header.json").is_file()
        click("Verify Vault Integrity")
        assert any("file data verified" in body for _, body in messages)
        restore_folders = iter((str(backup_parent / "vault.backup"), str(backup_parent)))
        monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: next(restore_folders))
        monkeypatch.setattr(window, "_recovery_key", lambda: recovery)
        click("Restore Backup to New Folder")
        assert not warnings, warnings
        restored = Container.unlock(backup_parent / "vault.backup.restored", password="correct horse")
        assert restored.list_files() == ["notes.txt"]
        restored.close()
        window.files.setCurrentRow(1)
        click("Move to Recycle Bin")
        assert vault.list_files() == []
        assert vault.list_trash()
        window.trash_items.setCurrentRow(0)
        click("Restore Selected File")
        assert vault.list_files() == ["notes.txt"]
        source.write_text("updated contents")
        vault.import_file(source, "notes.txt")
        window._refresh()
        window.version_items.setCurrentRow(0)
        click("Restore Selected Version")
        original = tmp_path / "original.txt"
        vault.read_file("notes.txt", original)
        assert original.read_text() == "encrypted round trip"
        shown_keys = []
        monkeypatch.setattr(QMessageBox, "exec", lambda box: shown_keys.append(box.informativeText()))
        click("Generate New Recovery Key")
        assert len(shown_keys) == 1 and shown_keys[0] != recovery
        with pytest.raises(Exception):
            Container.unlock(vault.root, recovery=recovery)
        recovery = shown_keys[0]
        passwords = iter(("correct horse", "changed horse", "changed horse"))
        monkeypatch.setattr(window, "_password", lambda _title: next(passwords))
        click("Change Passphrase")
        changed = Container.unlock(vault.root, password="changed horse")
        changed.close()
        with pytest.raises(Exception):
            Container.unlock(vault.root, password="correct horse")
        window.shell.show_page("My Files")
        window.files.setCurrentRow(1)
        monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("renamed.txt", True))
        click("Rename")
        assert vault.list_files() == ["renamed.txt"]
        window.shell.show_page("Dashboard")
        bell = next(button for button in window.dashboard.findChildren(QPushButton)
                    if button.toolTip().startswith("Notifications"))
        bell.click()
        assert any("Notifications are not available" in body for _, body in messages)
        window.lock()
        assert window.auth_pages.currentIndex() == 1
        window.login_recovery_mode.click()
        monkeypatch.setattr(window, "_password", lambda _title: None)
        window.login_password.setText(recovery)
        click("Unlock")
        assert window.vault is not None
        opened = window.vault
        click("□")
        app.processEvents()
        assert window.isMaximized()
        click("□")
        app.processEvents()
        assert not window.isMaximized()
        click("−")
        app.processEvents()
        assert window.isMinimized()
        window.showNormal()
        click("×")
        assert opened.closed
    finally:
        if window.vault is not None:
            window.vault.close()
        window.usb_timer.stop()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_trusted_device_button_opens_matching_vault(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, _ = Container.create(tmp_path / "SafeVault", "correct horse")
    cid = vault.cid.hex()
    vault.close()
    registration = "a" * 32
    class Binding:
        container_id = cid
        registration_id = registration
        def path_on_drive(self, _letter):
            return tmp_path / "SafeVault"
    def open_registered(_cls, path):
        opened = Container.unlock(path, password="correct horse")
        opened.header["host"] = {"registration_id": registration}
        return opened
    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    monkeypatch.setattr(desktop, "running_service_pid", lambda: 123)
    monkeypatch.setattr(desktop.HostBindingStore, "bindings", lambda *args, **kwargs: [Binding()])
    monkeypatch.setattr(Container, "_unlock_registered_host", classmethod(open_registered))
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    app = QApplication.instance() or QApplication([])
    window = desktop.VaultWindow()
    window.service_events.available = True
    try:
        button = next(button for button in window.shell.findChildren(QPushButton)
                      if button.text().strip() == "Unlock with This Trusted Laptop")
        button.click()
        assert window.vault is not None
        assert window.auto_unlocked
        assert window.auto_service_pid == 123
    finally:
        window.lock()
        window.close()
