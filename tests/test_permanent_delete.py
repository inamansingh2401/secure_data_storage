import sys

import pytest

from secure_pendrive import cli
from secure_pendrive.engine import Container, ContainerError

PASSWORD = "correct horse"


@pytest.fixture
def vault(tmp_path):
    """keep.txt and gone.txt, each with two versions, plus gone.txt in the bin."""
    opened, _ = Container.create(tmp_path / "SafeVault", PASSWORD)
    source = tmp_path / "source.txt"
    for name in ("keep.txt", "gone.txt"):
        for text in ("old " + name, "new " + name):
            source.write_text(text)
            opened.import_file(source, name)
    opened.move_to_trash("gone.txt")
    yield opened
    opened.close()


def chunks(vault):
    return {path.name for path in (vault.root / "chunks").iterdir()}


def test_delete_frees_every_version_and_keeps_other_files(vault, tmp_path):
    vault.create_backup(tmp_path / "backup")
    before = chunks(vault)
    size = sum(path.stat().st_size for path in (vault.root / "chunks").iterdir())
    (item_id,) = vault.list_trash()
    freed = vault.delete_from_trash(item_id)
    assert vault.list_trash() == {}
    assert len(before) == 4 and len(chunks(vault)) == 2
    assert freed == size - sum(path.stat().st_size for path in (vault.root / "chunks").iterdir())
    vault.verify()
    vault.restore_version("keep.txt", 0)
    vault.read_file("keep.txt", tmp_path / "out.txt")
    assert (tmp_path / "out.txt").read_text() == "old keep.txt"
    with pytest.raises(ContainerError):
        vault.restore_from_trash(item_id)
    backup = Container.unlock(tmp_path / "backup", password=PASSWORD)
    assert list(backup.list_trash().values()) == ["gone.txt"]
    backup.close()


@pytest.mark.parametrize("slot", ["slot0.json", "slot1.json"])
def test_either_index_copy_works_after_delete(vault, slot):
    vault.delete_from_trash(*vault.list_trash())
    (vault.root / slot).write_text("damaged")
    reopened = Container.unlock(vault.root, password=PASSWORD)
    assert reopened.index_damaged
    assert reopened.list_trash() == {}
    reopened.verify()
    reopened.close()


@pytest.mark.parametrize("allowed", [0, 1])
def test_interrupted_index_update_deletes_no_data(vault, monkeypatch, allowed):
    before = chunks(vault)
    commit, calls = Container._commit, []

    def failing(self, manifest):
        calls.append(1)
        if len(calls) > allowed:
            raise OSError("simulated removal")
        commit(self, manifest)

    with monkeypatch.context() as patch:
        patch.setattr(Container, "_commit", failing)
        with pytest.raises(OSError, match="simulated removal"):
            vault.delete_from_trash(*vault.list_trash())
    assert chunks(vault) == before
    reopened = Container.unlock(vault.root, password=PASSWORD)
    reopened.verify()
    assert len(reopened.list_trash()) == 1 - allowed
    reopened.close()


def test_refuses_unknown_items_and_damaged_index(vault):
    before = chunks(vault)
    (item_id,) = vault.list_trash()
    for bad in ((), ("missing",), (item_id, "missing")):
        with pytest.raises(ContainerError, match="does not exist"):
            vault.delete_from_trash(*bad)
    newest = vault._manifest()["generation"]
    (vault.root / f"slot{(newest + 1) % 2}.json").write_text("damaged")
    with pytest.raises(ContainerError, match="damaged"):
        vault.delete_from_trash(item_id)
    assert chunks(vault) == before
    assert list(vault.list_trash()) == [item_id]


def test_cli_needs_typed_confirmation(vault, monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: PASSWORD)
    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")
    assert cli.main(["empty-trash", str(vault.root)]) == 1
    assert vault.list_trash()
    monkeypatch.setattr("builtins.input", lambda _prompt: "DELETE")
    (item_id,) = vault.list_trash()
    assert cli.main(["delete-permanently", str(vault.root), item_id]) == 0
    assert vault.list_trash() == {}
    assert cli.main(["empty-trash", str(vault.root)]) == 0
    assert "already empty" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_desktop_delete_and_empty(vault, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

    from secure_pendrive import desktop

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    monkeypatch.setattr(desktop, "removable_drives", lambda: ())
    answers, messages = [QMessageBox.StandardButton.No], []
    monkeypatch.setattr(QMessageBox, "question", lambda *args: messages.append(args[2]) or answers[0])
    monkeypatch.setattr(QMessageBox, "information", lambda *args: messages.append(args[2]))
    app = QApplication.instance() or QApplication([])
    for name in ("a.txt", "b.txt"):
        vault.import_file(tmp_path / "source.txt", name)
        vault.move_to_trash(name)
    window = desktop.VaultWindow()
    window.vault, window.root, window.guard = vault, vault.root, vault.guard

    def button(text):
        return next(item for item in window.shell.findChildren(QPushButton) if item.text() == text)

    try:
        window._show_open()
        assert not button("Delete Permanently").isEnabled()
        window.trash_items.setCurrentRow(0)
        button("Delete Permanently").click()
        assert '"a.txt"' in messages[-1] and len(vault.list_trash()) == 3
        answers[0] = QMessageBox.StandardButton.Yes
        button("Delete Permanently").click()
        assert sorted(vault.list_trash().values()) == ["b.txt", "gone.txt"]
        assert "freed" in messages[-1]
        button("Empty Recycle Bin").click()
        assert "all 2 files" in messages[-2]
        assert vault.list_trash() == {} and window.trash_items.count() == 0
        assert not button("Empty Recycle Bin").isEnabled()
        assert vault.list_files() == ["keep.txt"]
    finally:
        window.lock()
        window.close()
        app.processEvents()
