"""Windows volume-change notifications used to lock an open USB session."""

from __future__ import annotations

import ctypes
import struct
import sys
from ctypes import wintypes

from PySide6.QtCore import QAbstractNativeEventFilter

WM_DEVICECHANGE = 0x0219
DBT_DEVICEARRIVAL = 0x8000
DBT_DEVICEREMOVEPENDING = 0x8003
DBT_DEVICEREMOVECOMPLETE = 0x8004
DBT_DEVTYP_VOLUME = 2
DBTF_NET = 2
_VOLUME_BYTES = 20


def parse_volume_event(code: int, record: bytes) -> tuple[str, frozenset[str]] | None:
    """Decode a bounded DEV_BROADCAST_VOLUME record into drive letters."""
    if code not in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVEPENDING, DBT_DEVICEREMOVECOMPLETE):
        return None
    if len(record) < _VOLUME_BYTES:
        return None
    size, kind, _reserved, mask, flags = struct.unpack_from("<IIIIH", record)
    if size < _VOLUME_BYTES or kind != DBT_DEVTYP_VOLUME or flags & DBTF_NET:
        return None
    drives = frozenset(chr(ord("A") + index) for index in range(26) if mask & (1 << index))
    if not drives:
        return None
    action = "arrival" if code == DBT_DEVICEARRIVAL else "removal"
    return action, drives


def _read_process_memory(address: int, size: int) -> bytes | None:
    """Read OS-supplied message data without dereferencing a bad pointer."""
    if not address or sys.platform != "win32":
        return None
    kernel32 = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    output = ctypes.create_string_buffer(size)
    copied = ctypes.c_size_t()
    if not kernel32.ReadProcessMemory(kernel32.GetCurrentProcess(), ctypes.c_void_p(address),
                                      output, size, ctypes.byref(copied)) or copied.value != size:
        return None
    return output.raw


class WindowsVolumeFilter(QAbstractNativeEventFilter):
    def __init__(self, on_event):
        super().__init__()
        self.on_event = on_event

    def nativeEventFilter(self, event_type, message):
        if sys.platform != "win32" or bytes(event_type) != b"windows_generic_MSG":
            return False
        native = wintypes.MSG.from_address(int(message))
        if native.message != WM_DEVICECHANGE:
            return False
        payload = _read_process_memory(native.lParam, _VOLUME_BYTES)
        if payload is not None:
            event = parse_volume_event(native.wParam, payload)
            if event is not None:
                self.on_event(*event)
        return False
