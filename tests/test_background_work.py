import os
import sys
import threading
import time

import pytest

from secure_pendrive import engine
from secure_pendrive.engine import Container, ContainerError, OperationCancelled

PASSWORD = "correct horse"
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop flow")


@pytest.fixture
def stored(tmp_path, monkeypatch):
    """A vault holding one ten-chunk file, using small chunks for speed."""
    monkeypatch.setattr(engine, "CHUNK", 64 * 1024)
    source = tmp_path / "source.bin"
    source.write_bytes(os.urandom(10 * 64 * 1024))
    vault, recovery = Container.create(tmp_path / "SafeVault", PASSWORD)
    vault.import_file(source, "big.bin")
    yield vault, recovery, source
    vault.close()


def cancel_at(share):
    def progress(done, total):
        if done >= total * share:
            raise OperationCancelled("Cancelled")
    return progress


def tree(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*")
            if path.is_file() and path.name != ".writer.lock"}


def test_progress_rises_to_the_total(stored, tmp_path):
    vault, recovery, source = stored
    backup = tmp_path / "backup"
    for work in (lambda report: vault.import_file(source, "again.bin", report),
                 lambda report: vault.read_file("big.bin", tmp_path / "out.bin", report),
                 vault.verify,
                 lambda report: vault.create_backup(backup, report),
                 lambda report: Container.restore_backup(backup, tmp_path / "restored", PASSWORD, recovery, report)):
        seen = []
        work(lambda done, total: seen.append((done, total)))
        assert seen[0][0] == 0 and seen[-1][0] == seen[-1][1] > 0
        assert seen == sorted(seen) and len({total for _, total in seen}) == 1
    assert (tmp_path / "out.bin").read_bytes() == source.read_bytes()


@pytest.mark.parametrize("share", [0, 0.5, 0.9])
def test_cancel_leaves_no_trace(stored, tmp_path, share):
    vault, recovery, source = stored
    vault.create_backup(tmp_path / "good")
    out = tmp_path / "out.bin"
    out.write_bytes(b"keep")
    before, outside = tree(vault.root), sorted(tmp_path.iterdir())
    for work in (lambda report: vault.import_file(source, "again.bin", report),
                 lambda report: vault.read_file("big.bin", out, report),
                 vault.verify,
                 lambda report: vault.create_backup(tmp_path / "backup", report),
                 lambda report: Container.restore_backup(tmp_path / "good", tmp_path / "restored",
                                                         PASSWORD, recovery, report)):
        with pytest.raises(OperationCancelled):
            work(cancel_at(share))
    assert tree(vault.root) == before
    assert sorted(tmp_path.iterdir()) == outside
    assert out.read_bytes() == b"keep"


def test_close_during_import_never_writes_with_a_blank_key(stored):
    vault, _, source = stored
    before = tree(vault.root)

    def close_from_another_thread(done, total):
        if done == total:  # the last moment before the index is written
            worker = threading.Thread(target=vault.close)
            worker.start()
            worker.join()

    with pytest.raises(ContainerError):
        vault.import_file(source, "again.bin", close_from_another_thread)
    after = tree(vault.root)
    assert {name: after[name] for name in before} == before
    reopened = Container.unlock(vault.root, password=PASSWORD)
    assert reopened.list_files() == ["big.bin"] and not reopened.index_damaged
    reopened.verify()
    reopened.close()


def test_commit_uses_real_key_or_nothing(stored, monkeypatch):
    vault, _, _ = stored
    before = tree(vault.root)
    encode = engine._encode

    def close_then_encode(value):
        vault.close()  # lands between the session check and encryption
        return encode(value)

    manifest = vault._manifest()
    manifest["generation"] += 1
    with monkeypatch.context() as patch:
        patch.setattr(engine, "_encode", close_then_encode)
        vault._commit(manifest)
    assert tree(vault.root) != before
    reopened = Container.unlock(vault.root, password=PASSWORD)
    assert reopened._manifest()["generation"] == manifest["generation"] and not reopened.index_damaged
    reopened.close()


@pytest.fixture
def window(stored, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox

    from secure_pendrive import desktop

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    monkeypatch.setattr(desktop, "removable_drives", lambda: ())
    app = QApplication.instance() or QApplication([])
    view = desktop.VaultWindow()
    view.messages = []
    for kind in ("warning", "information"):
        monkeypatch.setattr(QMessageBox, kind, lambda _p, _t, body: view.messages.append(body))
    view.vault, view.root, view.guard = stored[0], stored[0].root, stored[0].guard
    view._show_open()
    yield view
    if view.vault is not None:
        view.lock()
    view.close()
    app.processEvents()


def slow(progress, seconds=20.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        progress(1, 2)
        time.sleep(0.01)


@windows_only
def test_window_stays_responsive_and_cancel_is_silent(window):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    ticks, seen = [], []
    pulse = QTimer()
    pulse.timeout.connect(lambda: ticks.append(1))
    pulse.start(10)

    def click_cancel():
        box = QApplication.activeModalWidget()
        seen.append((box.bar.value(), window.timer.isActive(), window.close()))
        box.cancel.click()

    QTimer.singleShot(600, click_cancel)
    with pytest.raises(OperationCancelled) as caught:
        window._run("Working", slow, window.vault)
    pulse.stop()
    assert seen == [(50, False, False)]  # progress shown, idle lock paused, close refused
    assert len(ticks) > 15
    assert window.timer.isActive() and window._job is None
    window._error(caught.value)
    assert window.messages == []


@windows_only
def test_removal_during_work_stops_it(window):
    from PySide6.QtCore import QTimer

    vault = window.vault
    QTimer.singleShot(400, vault.close)  # what the USB removal event does
    started = time.monotonic()
    with pytest.raises(ContainerError, match="locked before this finished"):
        window._run("Working", slow, vault)
    assert time.monotonic() - started < 5


@windows_only
def test_errors_and_results_reach_the_caller(window):
    assert window._run("Working", lambda _progress: 42, window.vault) == 42

    def fail(_progress):
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        window._run("Working", fail, window.vault)
