import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from secure_pendrive import host_binding
from secure_pendrive.engine import ContainerError
from secure_pendrive.host_binding import HostBinding, HostBindingStore, binding_for


GUID = "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\"
CID = "a" * 32
RID = "b" * 32


def _record(parts=None):
    return {"version": 1, "container_id": CID, "registration_id": RID,
            "volume_guid": GUID, "parts": ["vault"] if parts is None else parts}


def test_binding_rejects_path_escape_and_invalid_identity():
    binding = HostBinding.parse(_record())
    assert binding.record() == _record()
    for parts in ([".."], ["vault", ".."], ["C:\\other"], ["/other"], []):
        with pytest.raises(ContainerError):
            HostBinding.parse(_record(parts))
    for field, value in (("version", True), ("container_id", "wrong"),
                         ("registration_id", "wrong"), ("volume_guid", "wrong")):
        record = _record()
        record[field] = value
        with pytest.raises(ContainerError):
            HostBinding.parse(record)


def test_binding_store_and_mounted_path_match(tmp_path, monkeypatch):
    volume = tmp_path / "volume"
    vault_path = volume / "vault"
    vault_path.mkdir(parents=True)
    (vault_path / "header.json").write_text(json.dumps({"container_id": CID,
                                                        "host": {"registration_id": RID}}))
    monkeypatch.setattr(host_binding, "removable_volume_guid", lambda letter: GUID if letter == "F" else None)
    monkeypatch.setattr(host_binding, "_drive_root", lambda letter: volume)
    binding = HostBinding.parse(_record())
    store = HostBindingStore(tmp_path / "bindings")
    store.save(binding)
    assert store.bindings() == [binding]
    assert binding.path_on_drive("F") == vault_path
    assert binding.path_on_drive("G") is None
    (vault_path / "header.json").write_text(json.dumps({"container_id": CID, "host": "invalid"}))
    assert binding.path_on_drive("F") is None
    store.delete(CID)
    assert store.bindings() == []


def test_binding_capture_requires_registered_host_on_removable_volume(tmp_path, monkeypatch):
    volume = tmp_path / "volume"
    vault_path = volume / "vault"
    vault_path.mkdir(parents=True)
    monkeypatch.setattr(host_binding, "_drive_root", lambda _letter: volume)
    monkeypatch.setattr(host_binding, "removable_volume_guid", lambda _letter: GUID)
    container = SimpleNamespace(root=vault_path, cid=bytes.fromhex(CID),
                                header={"host": {"registration_id": RID}, "header_mac_version": 1},
                                _check_session=lambda: None)
    assert binding_for(container) == HostBinding.parse(_record())
    container.header = {}
    with pytest.raises(ContainerError):
        binding_for(container)


def test_binding_store_ignores_corrupt_record(tmp_path):
    store = HostBindingStore(tmp_path)
    (tmp_path / (CID + ".json")).write_bytes(b"x" * 4097)
    assert store.bindings() == []
    with pytest.raises(ContainerError):
        store.bindings(strict=True)


def test_strict_binding_store_rejects_non_directory(tmp_path):
    path = tmp_path / "host-bindings"
    path.write_text("not a directory")
    with pytest.raises(ContainerError):
        HostBindingStore(path).bindings(strict=True)
