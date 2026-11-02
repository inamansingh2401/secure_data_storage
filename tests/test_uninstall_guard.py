import sys

import pytest

from secure_pendrive.host_binding import HostBinding, HostBindingStore
from secure_pendrive.uninstall_guard import authorize_uninstall


@pytest.mark.skipif(sys.platform != "win32", reason="Windows uninstaller only")
def test_silent_uninstall_rejects_registered_or_damaged_host(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    store = HostBindingStore()
    assert authorize_uninstall(noninteractive=True) == 0
    store.save(HostBinding.parse({
        "version": 1, "container_id": "a" * 32, "registration_id": "b" * 32,
        "volume_guid": "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\",
        "parts": ["vault"],
    }))
    assert authorize_uninstall(noninteractive=True) == 1
    (store.root / ("a" * 32 + ".json")).write_text("broken")
    assert authorize_uninstall(noninteractive=True) == 1
