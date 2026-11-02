import json
import sys

import pytest

from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.host_binding import HostBinding, HostBindingStore
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name
from secure_pendrive.uninstall_guard import revoke_bound_host


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG and DPAPI only")
def test_revocation_requires_both_credentials_and_preserves_vault(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    source = tmp_path / "source.bin"
    source.write_bytes(b"encrypted file survives host revocation")
    vault.import_file(source, "source.bin")
    registration = vault.register_host("correct horse", recovery)
    registration_id = bytes.fromhex(registration["registration_id"])
    binding_store = HostBindingStore()
    binding = HostBinding.parse({
        "version": 1, "container_id": vault.cid.hex(),
        "registration_id": registration["registration_id"],
        "volume_guid": "\\\\?\\Volume{470df652-5d84-11f1-b684-502e913c8d8b}\\",
        "parts": ["vault"],
    })
    binding_store.save(binding)
    try:
        before = (vault.root / "header.json").read_bytes()
        with pytest.raises(ContainerError):
            vault.revoke_host("wrongpass123", recovery)
        with pytest.raises(ContainerError):
            vault.revoke_host("correct horse", "wrong")
        assert (vault.root / "header.json").read_bytes() == before

        revoke_bound_host(binding, vault.root, "correct horse", recovery)
        assert "host" not in json.loads((vault.root / "header.json").read_text())
        assert binding_store.bindings() == []
        with pytest.raises(ContainerError):
            HostSecretStore().load(vault.cid, registration_id)
        with pytest.raises(ContainerError):
            CngSigningKey(key_name(vault.cid, registration_id)).public_key()
        with pytest.raises(ContainerError):
            Container._unlock_registered_host(vault.root)
        for credential in ({"password": "correct horse"}, {"recovery": recovery}):
            opened = Container.unlock(vault.root, **credential)
            try:
                destination = tmp_path / ("out-" + next(iter(credential)))
                opened.read_file("source.bin", destination)
                assert destination.read_bytes() == source.read_bytes()
            finally:
                opened.close()
        assert not vault.revoke_host("correct horse", recovery)
    finally:
        vault.close()
        binding_store.delete(vault.cid.hex())
        HostSecretStore().delete(vault.cid, registration_id)
        try:
            CngSigningKey(key_name(vault.cid, registration_id)).delete()
        except ContainerError:
            pass


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG and DPAPI only")
def test_revocation_can_retry_local_cleanup_after_header_commit(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    registration = vault.register_host("correct horse", recovery)
    registration_id = bytes.fromhex(registration["registration_id"])
    real_delete = HostSecretStore.delete
    calls = 0

    def fail_once(self, cid, rid):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("simulated local cleanup failure")
        return real_delete(self, cid, rid)

    monkeypatch.setattr(HostSecretStore, "delete", fail_once)
    try:
        with pytest.raises(ContainerError, match="local cleanup failed"):
            vault.revoke_host("correct horse", recovery)
        opened = Container.unlock(vault.root, password="correct horse")
        assert "host" not in opened.header
        opened.close()
        assert HostSecretStore().registration_ids(vault.cid) == [registration_id]
        assert vault.revoke_host("correct horse", recovery) is False
        assert HostSecretStore().registration_ids(vault.cid) == []
    finally:
        vault.close()
        real_delete(HostSecretStore(), vault.cid, registration_id)
        try:
            CngSigningKey(key_name(vault.cid, registration_id)).delete()
        except ContainerError:
            pass
