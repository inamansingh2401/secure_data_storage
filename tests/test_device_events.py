import ctypes
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from ctypes import wintypes

import pytest

from secure_pendrive.device_events import (
    DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVTYP_VOLUME,
    WM_DEVICECHANGE, WindowsVolumeFilter, parse_volume_event,
)


def _volume(mask: int, flags: int = 0) -> bytes:
    return struct.pack("<IIIIH", 20, DBT_DEVTYP_VOLUME, 0, mask, flags) + b"\x00\x00"


def test_volume_event_decodes_all_drive_bits_and_rejects_network():
    mask = (1 << 4) | (1 << 25)
    assert parse_volume_event(DBT_DEVICEARRIVAL, _volume(mask)) == ("arrival", frozenset({"E", "Z"}))
    assert parse_volume_event(DBT_DEVICEREMOVECOMPLETE, _volume(mask)) == ("removal", frozenset({"E", "Z"}))
    assert parse_volume_event(DBT_DEVICEARRIVAL, _volume(mask, 2)) is None
    assert parse_volume_event(DBT_DEVICEARRIVAL, b"short") is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows messages only")
def test_native_volume_filter_delivers_notification():
    messages = []
    native_filter = WindowsVolumeFilter(lambda *args: messages.append(args))
    payload = ctypes.create_string_buffer(_volume(1 << 4))
    message = wintypes.MSG()
    message.message = WM_DEVICECHANGE
    message.wParam = DBT_DEVICEREMOVECOMPLETE
    message.lParam = ctypes.addressof(payload)
    assert native_filter.nativeEventFilter(b"windows_generic_MSG", ctypes.addressof(message)) is False
    assert messages == [("removal", frozenset({"E"}))]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop only")
def test_desktop_invalidates_session_on_matching_drive(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication, QMessageBox

    from secure_pendrive.desktop import VaultWindow
    from secure_pendrive.engine import Container

    app = QApplication.instance() or QApplication([])
    window = VaultWindow()
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    window.vault = vault
    window.root = vault.root
    window.guard = vault.guard
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    try:
        window._on_volume_event("removal", frozenset({"Z"}))
        assert not vault.closed
        window.guard = SimpleNamespace(root=Path("Z:\\vault"))
        window._on_volume_event("removal", frozenset({"Z"}))
        assert vault.closed
        app.processEvents()
        assert window.vault is None
    finally:
        window.lock()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop only")
@pytest.mark.parametrize("current_service_pid", [None, 456])
def test_desktop_auto_session_locks_when_service_stops_or_restarts(tmp_path, monkeypatch, current_service_pid):
    from PySide6.QtWidgets import QApplication, QMessageBox

    from secure_pendrive import desktop
    from secure_pendrive.engine import Container

    app = QApplication.instance() or QApplication([])
    window = desktop.VaultWindow()
    vault, _ = Container.create(tmp_path / "vault", "correct horse")
    window.vault, window.root, window.guard = vault, vault.root, vault.guard
    window.auto_unlocked = True
    window.auto_service_pid = 123
    monkeypatch.setattr(desktop, "running_service_pid", lambda: current_service_pid)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    try:
        window._check_container()
        assert vault.closed
        assert window.vault is None
        assert not window.auto_unlocked
    finally:
        window.lock()
        app.removeNativeEventFilter(window.volume_filter)
        app.removeEventFilter(window)
        window.close()
