import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")


@pytest.fixture
def window(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox

    from secure_pendrive import desktop

    app = QApplication.instance() or QApplication([])
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    view = desktop.VaultWindow()
    view.warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _parent, _title, body: view.warnings.append(body))
    monkeypatch.setattr(QMessageBox, "information", lambda *args: None)
    yield view
    if view.vault is not None:
        view.lock()
    view.close()
    app.processEvents()


def open_vault(window, tmp_path):
    from secure_pendrive.engine import Container

    vault, _ = Container.create(tmp_path / "SafeVault", "correct horse")
    source = tmp_path / "file.txt"
    source.write_text("contents")
    vault.import_file(source)
    window.vault, window.root, window.guard = vault, vault.root, vault.guard
    window._show_open()
    return source


def test_lock_while_import_dialog_is_open(window, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog, QInputDialog

    source = open_vault(window, tmp_path)

    def choose(*_args):
        window.lock()
        return [str(source)], ""

    monkeypatch.setattr(QFileDialog, "getOpenFileNames", choose)
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("new.txt", True))
    window.import_file()
    assert "locked" in window.warnings[-1]


def test_lock_while_export_password_is_open(window, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog

    open_vault(window, tmp_path)
    window.files.setCurrentRow(0)
    destination = tmp_path / "exported.txt"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(destination), ""))

    def password(_title):
        window.lock()
        return "correct horse"

    monkeypatch.setattr(window, "_password", password)
    window.export_file()
    assert "locked" in window.warnings[-1]
    assert not destination.exists()


def test_second_backup_gets_its_own_folder(window, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog

    open_vault(window, tmp_path)
    parent = tmp_path / "backups"
    parent.mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(parent))
    window.backup()
    window.backup()
    assert not window.warnings
    assert len(list(parent.iterdir())) == 2


def test_file_buttons_follow_selection(window, tmp_path):
    open_vault(window, tmp_path)
    window.vault.create_folder("docs")
    window._refresh()
    assert not any(button.isEnabled() for button in window.file_actions)
    window.files.setCurrentRow(0)  # A folder cannot be exported or renamed.
    assert not any(button.isEnabled() for button in window.file_actions)
    window.files.setCurrentRow(1)
    assert all(button.isEnabled() for button in window.file_actions)
    window._refresh()
    assert window._selected_file() == "file.txt"


def test_recovery_key_needs_confirmation(window):
    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QMessageBox

    states = []

    def confirm():
        box = QApplication.activeModalWidget()
        button = box.button(QMessageBox.StandardButton.Ok)
        QTest.keyClick(box, Qt.Key.Key_Escape)
        states.extend((button.isEnabled(), box.isVisible()))
        box.checkBox().click()
        states.append(button.isEnabled())
        button.click()

    QTimer.singleShot(200, confirm)
    window._show_recovery_key("Save", "Save this key", "ABCD-ABCD")
    assert states == [False, True, True]


def test_manual_lock_blocks_trusted_button_until_credential(window, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    open_vault(window, tmp_path)
    cid, path, registration = window.vault.cid.hex(), window.vault.root, "a" * 32
    binding = SimpleNamespace(container_id=cid, registration_id=registration,
                              path_on_drive=lambda _letter: path)

    def open_registered(_cls, location):
        opened = Container.unlock(location, password="correct horse")
        opened.header["host"] = {"registration_id": registration}
        return opened

    monkeypatch.setattr(desktop, "running_service_pid", lambda: 123)
    monkeypatch.setattr(desktop.HostBindingStore, "bindings", lambda *args, **kwargs: [binding])
    monkeypatch.setattr(Container, "_unlock_registered_host", classmethod(open_registered))
    window.service_events.available = True

    def press_trusted():
        window.selected_usb = SimpleNamespace(drive=SimpleNamespace(drive="F:"), vaults=(path,))
        window.unlock_trusted_usb()

    window.vault.header["host"] = {"registration_id": registration}
    window.lock()
    press_trusted()
    assert window.vault is None
    assert "locked" in window.login_error.text()
    # The marker must survive an app restart.
    assert desktop.LockMarkers().contains(cid)

    # A reconnect is a fresh arrival, so automatic unlock works again.
    window._try_auto_unlock("F")
    assert window.vault is not None
    assert not desktop.LockMarkers().contains(cid)

    # Drive removal closes the vault without marking it.
    window.vault.close()
    window.lock()
    press_trusted()
    assert window.vault is not None


def test_recovery_session_can_export_and_set_passphrase(window, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    from secure_pendrive.engine import Container

    vault, recovery = Container.create(tmp_path / "SafeVault", "correct horse")
    source = tmp_path / "file.txt"
    source.write_text("contents")
    vault.import_file(source)
    vault.close()
    window._refresh_usb()
    answers = [QMessageBox.StandardButton.No, QMessageBox.StandardButton.Yes]
    monkeypatch.setattr(QMessageBox, "question", lambda *args: answers.pop(0))

    def unlock():
        window.login_recovery_mode.click()
        window.login_password.setText(recovery)
        window.unlock_selected_usb()

    unlock()
    destination = tmp_path / "exported.txt"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(destination), ""))
    monkeypatch.setattr(window, "_recovery_key", lambda: recovery)
    window.files.setCurrentRow(0)
    window.export_file()
    assert destination.read_text() == "contents"
    window.lock()
    monkeypatch.setattr(window, "_password", lambda _title: "fresh passphrase words")
    unlock()
    assert not window.warnings
    assert not window.opened_with_recovery
    Container.unlock(window.root, password="fresh passphrase words").close()


def test_damaged_index_warns_on_open(window, tmp_path):
    open_vault(window, tmp_path)
    newest = window.vault._manifest()["generation"] % 2
    (window.root / f"slot{newest}.json").write_text("damaged")
    window._show_open()
    assert "damaged" in window.warnings[-1]


def test_long_vault_path_keeps_settings_buttons_visible(window, tmp_path):
    from PySide6.QtWidgets import QApplication, QScrollArea

    from secure_pendrive.engine import Container

    vault, _ = Container.create(tmp_path / ("long-folder-name-" * 5) / "SafeVault", "correct horse")
    window.vault, window.root, window.guard = vault, vault.root, vault.guard
    window.resize(window.minimumSize())
    window._show_open()
    window.shell.show_page("Settings")
    window.show()
    QApplication.processEvents()
    page = window.shell.pages["Settings"]
    assert isinstance(page, QScrollArea)
    assert page.horizontalScrollBar().maximum() == 0


def test_setup_refuses_weak_passphrase_before_confirming(window, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    from secure_pendrive import desktop

    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _p, _t, body: warnings.append(body))
    monkeypatch.setattr(QMessageBox, "question", lambda *_args: pytest.fail("asked to create the vault"))
    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    window._refresh_usb()
    window.signup_name.setText("Asha")
    for weak in ("short", "password1234"):
        window.signup_password.setText(weak)
        window.signup_confirm.setText(weak)
        window.setup_selected_usb()
    assert "10" in warnings[0] and "less predictable" in warnings[1]
    assert not (tmp_path / "SafeVault").exists()
