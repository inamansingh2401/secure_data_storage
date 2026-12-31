import os
import subprocess
import sys

import pytest

from secure_pendrive import cli, engine
from secure_pendrive.bulk_import import plan_folder
from secure_pendrive.engine import Container, ContainerError, OperationCancelled

PASSWORD = "correct horse"


@pytest.fixture
def vault(tmp_path):
    opened, _ = Container.create(tmp_path / "usb" / "SafeVault", PASSWORD)
    yield opened
    opened.close()


@pytest.fixture
def photos(tmp_path):
    root = tmp_path / "photos"
    (root / "2026" / "june").mkdir(parents=True)
    (root / "empty").mkdir()
    (root / "cover.jpg").write_bytes(b"cover")
    (root / "2026" / "a.jpg").write_bytes(b"a" * 1000)
    (root / "2026" / "june" / "b.jpg").write_bytes(b"")
    return root


def chunks(vault):
    return sorted(path.name for path in (vault.root / "chunks").iterdir())


def test_folder_import_keeps_structure_in_one_commit(vault, photos, tmp_path):
    before = vault._manifest()["generation"]
    plan = plan_folder(photos, vault.root)
    seen = []
    assert plan.skipped == []
    assert vault.import_files(plan.files, plan.folders, lambda *args: seen.append(args)) == []
    assert vault._manifest()["generation"] == before + 1
    assert vault.list_folders() == ["photos", "photos/2026", "photos/2026/june", "photos/empty"]
    assert sorted(vault.list_files()) == ["photos/2026/a.jpg", "photos/2026/june/b.jpg", "photos/cover.jpg"]
    assert seen[-1] == (1005, 1005)
    vault.read_file("photos/2026/a.jpg", tmp_path / "out")
    assert (tmp_path / "out").read_bytes() == b"a" * 1000
    # A second import adds versions and does not complain about existing folders.
    (photos / "cover.jpg").write_bytes(b"new cover")
    plan = plan_folder(photos, vault.root)
    assert vault.import_files(plan.files, plan.folders) == []
    assert vault.version_count("photos/cover.jpg") == 2
    vault.verify()


def test_bad_sources_are_reported_and_the_rest_imported(vault, tmp_path):
    good = tmp_path / "good.txt"
    good.write_text("good")
    vault.create_folder("taken")
    skipped = dict(vault.import_files([
        (good, "good.txt"), (tmp_path / "missing.txt", "missing.txt"), (good, "taken"),
        (good, "nowhere/good.txt"), (good, "bad\u0007name")]))
    assert vault.list_files() == ["good.txt"]
    assert set(skipped) == {"missing.txt", "taken", "nowhere/good.txt", "bad\u0007name"}
    assert len(chunks(vault)) == 1


def test_file_that_shrinks_mid_import_is_skipped_cleanly(vault, tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "CHUNK", 1024)
    paths = []
    for name in ("a.bin", "b.bin", "c.bin"):
        paths.append(tmp_path / name)
        paths[-1].write_bytes(os.urandom(4000))

    def shrink(done, _total):
        if done == 4000:
            paths[1].write_bytes(b"short")

    skipped = vault.import_files([(path, path.name) for path in paths], progress=shrink)
    assert [name for name, _ in skipped] == ["b.bin"]
    assert sorted(vault.list_files()) == ["a.bin", "c.bin"]
    assert len(chunks(vault)) == 8
    vault.verify()


@pytest.mark.parametrize("failure", [OperationCancelled("Cancelled"), OSError("drive full")])
def test_cancel_or_drive_failure_adds_nothing(vault, photos, failure):
    existing = photos / "cover.jpg"
    vault.import_file(existing, "kept.jpg")
    manifest, stored = vault._manifest(), chunks(vault)
    plan = plan_folder(photos, vault.root)

    def stop(done, _total):
        if done >= 1000:
            raise failure

    with pytest.raises(type(failure)):
        vault.import_files(plan.files, plan.folders, stop)
    assert vault._manifest() == manifest
    assert chunks(vault) == stored


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junctions")
def test_plan_skips_junctions_and_the_open_vault(vault, tmp_path):
    usb = tmp_path / "usb"
    (usb / "notes.txt").write_text("notes")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.txt").write_text("private")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(usb / "link"), str(outside)], check=True, capture_output=True)
    plan = plan_folder(usb, vault.root)
    assert [name for _, name in plan.files] == ["usb/notes.txt"]
    assert plan.folders == ["usb"]
    assert dict(plan.skipped) == {"usb/link": "links are not followed", "usb/SafeVault": "this is the open vault"}
    assert plan_folder(vault.root, vault.root).folders == []


def test_cli_imports_folder(vault, photos, monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: PASSWORD)
    assert cli.main(["import-folder", str(vault.root), str(photos)]) == 0
    assert "Imported photos" in capsys.readouterr().out
    assert len(vault.list_files()) == 3


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")
def test_desktop_multi_select_and_folder(vault, photos, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog, QMessageBox, QPushButton

    from secure_pendrive import desktop

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    monkeypatch.setattr(desktop, "removable_drives", lambda: ())
    asked, info, warned = [], [], []
    answer = [QMessageBox.StandardButton.No]
    monkeypatch.setattr(QMessageBox, "question", lambda *args: asked.append(args[2]) or answer[0])
    monkeypatch.setattr(QMessageBox, "information", lambda *args: info.append(args[2]))
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warned.append(args[2]))
    app = QApplication.instance() or QApplication([])
    window = desktop.VaultWindow()
    window.vault, window.root, window.guard = vault, vault.root, vault.guard

    def click(text):
        next(item for item in window.shell.findChildren(QPushButton) if item.text() == text).click()

    try:
        window._show_open()
        monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(photos))
        click("Import Folder")
        assert "3 files" in asked[-1] and vault.list_files() == []
        answer[0] = QMessageBox.StandardButton.Yes
        click("Import Folder")
        assert info[-1] == "Imported 3 files." and window.files.count() == 7
        click("Import Folder")
        assert "3 already in the vault" in asked[-1]

        chosen = [photos / "cover.jpg", photos / "2026" / "a.jpg"]
        monkeypatch.setattr(QFileDialog, "getOpenFileNames", lambda *args: ([str(path) for path in chosen], ""))
        monkeypatch.setattr(QInputDialog, "getItem", lambda *args: ("photos/empty", True))
        click("Import Files")
        assert {"photos/empty/cover.jpg", "photos/empty/a.jpg"} <= set(vault.list_files())

        chosen.append(photos / "missing.jpg")
        click("Import Files")
        assert "Imported 2 of 3 files" in warned[-1] and "missing.jpg" in warned[-1]

        monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(vault.root))
        click("Import Folder")
        assert "open vault" in warned[-1]

        usage = type("Usage", (), {"free": 10, "total": 100})()
        monkeypatch.setattr(desktop.shutil, "disk_usage", lambda _path: usage)
        click("Import Files")
        assert "Not enough space" in warned[-1]
    finally:
        window.lock()
        window.close()
        app.processEvents()
