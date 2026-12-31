import json
import sys

import pytest

from secure_pendrive import cli, engine
from secure_pendrive.engine import Container, ContainerError

OLD = "correct horse"
NEW = "brand new pass"


def test_recovery_key_replaces_forgotten_password(tmp_path):
    vault, recovery = Container.create(tmp_path / "vault", OLD)
    source = tmp_path / "in.txt"
    source.write_text("keep me")
    vault.import_file(source)
    mek = vault.mek
    vault.close()

    opened = Container.unlock(tmp_path / "vault", recovery=recovery)
    opened.reset_password(recovery, NEW)
    with pytest.raises(ContainerError):
        Container.unlock(opened.root, password=OLD)
    by_password = Container.unlock(opened.root, password=NEW)
    assert by_password.mek == mek
    by_password.read_file("in.txt", tmp_path / "out.txt")
    assert (tmp_path / "out.txt").read_text() == "keep me"
    assert Container.unlock(opened.root, recovery=recovery).mek == mek
    assert opened.header["recovery_regenerations"] == 0

    # The new password works in both flows that need password plus recovery key.
    opened.create_backup(tmp_path / "backup")
    Container.restore_backup(tmp_path / "backup", tmp_path / "restored", NEW, recovery)
    replacement = opened.regenerate_recovery(NEW)
    with pytest.raises(ContainerError):
        opened.reset_password(recovery, OLD)
    opened.reset_password(replacement, OLD)
    assert Container.unlock(opened.root, password=OLD).mek == mek


def test_rejected_reset_leaves_vault_unchanged(tmp_path, monkeypatch):
    vault, recovery = Container.create(tmp_path / "vault", OLD)
    _, other_recovery = Container.create(tmp_path / "other", OLD)
    header_path = vault.root / "header.json"
    before = header_path.read_bytes()
    for key, new in ((other_recovery, NEW), ("wrong", NEW), (recovery, "short"), (recovery, "x" * 17)):
        with pytest.raises(ContainerError):
            vault.reset_password(key, new)
        assert header_path.read_bytes() == before

    def fail(*_args):
        raise OSError("USB removed")

    with monkeypatch.context() as patch:
        patch.setattr(engine, "_replace_with_retry", fail)
        with pytest.raises(OSError):
            vault.reset_password(recovery, NEW)
    assert header_path.read_bytes() == before
    assert Container.unlock(vault.root, password=OLD).mek == vault.mek
    vault.close()
    with pytest.raises(ContainerError):
        vault.reset_password(recovery, NEW)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG and DPAPI only")
def test_reset_keeps_trusted_laptop(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", OLD)
    try:
        vault.register_host(OLD, recovery)
        host = vault.header["host"]
        vault.reset_password(recovery, NEW)
        assert json.loads((vault.root / "header.json").read_text())["host"] == host
        trusted = Container._unlock_registered_host(vault.root)
        assert trusted.mek == vault.mek
        trusted.close()
        assert Container.unlock(vault.root, recovery=recovery).mek == vault.mek
    finally:
        vault.revoke_host(NEW if "host" in vault.header else OLD, recovery)
        vault.close()


def test_cli_reset_password(tmp_path, monkeypatch, capsys):
    vault, recovery = Container.create(tmp_path / "vault", OLD)
    vault.close()
    answers = iter((recovery, NEW, "different one", recovery, NEW, NEW))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(answers))
    assert cli.main(["reset-password", str(vault.root)]) == 1
    Container.unlock(vault.root, password=OLD).close()
    assert cli.main(["reset-password", str(vault.root)]) == 0
    Container.unlock(vault.root, password=NEW).close()
    assert recovery not in capsys.readouterr().out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_desktop_reset_from_login_and_settings(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QPushButton

    from secure_pendrive import desktop

    vault, recovery = Container.create(tmp_path / "SafeVault", OLD)
    source = tmp_path / "in.txt"
    source.write_text("keep me")
    vault.import_file(source)
    vault.close()
    _, other_recovery = Container.create(tmp_path / "elsewhere" / "other", OLD)
    monkeypatch.setattr(desktop, "removable_drives", lambda: (tmp_path,))
    messages, warnings = [], []
    monkeypatch.setattr(QMessageBox, "information", lambda _p, _t, body: messages.append(body))
    monkeypatch.setattr(QMessageBox, "warning", lambda _p, _t, body: warnings.append(body))
    app = QApplication.instance() or QApplication([])
    window = desktop.VaultWindow()
    key, passwords = [other_recovery], []
    monkeypatch.setattr(window, "_recovery_key", lambda: key[0])
    monkeypatch.setattr(window, "_password", lambda _title: passwords.pop(0))

    def click(text):
        next(button for button in window.shell.findChildren(QPushButton) if button.text() == text).click()

    try:
        click("Forgot Passphrase?")  # wrong key: refused before asking for a passphrase
        assert len(warnings) == 1 and window.vault is None
        key[0] = recovery
        passwords[:] = [NEW, "different one"]
        click("Forgot Passphrase?")
        assert "do not match" in warnings[-1] and window.vault is None
        passwords[:] = [NEW, None]
        click("Forgot Passphrase?")  # cancelled
        assert window.vault is None
        Container.unlock(tmp_path / "SafeVault", password=OLD).close()

        passwords[:] = [NEW, NEW]
        click("Forgot Passphrase?")
        assert window.vault is not None and len(messages) == 1
        window.files.setCurrentRow(0)
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args: (str(tmp_path / "out.txt"), ""))
        passwords[:] = [NEW]
        click("Export")
        assert (tmp_path / "out.txt").read_text() == "keep me"

        session = window.vault
        passwords[:] = [OLD, OLD]
        click("Reset Forgotten Passphrase")
        assert window.vault is session and not session.closed
        Container.unlock(session.root, password=OLD).close()
        session.create_backup(tmp_path / "elsewhere" / "backup")
    finally:
        window.lock()
        window.usb_timer.stop()
        window.service_events.close()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()
