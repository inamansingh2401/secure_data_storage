import json
import sys

import pytest

from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name


pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG and DPAPI only")


def _cleanup(vault, registration_id):
    identity = bytes.fromhex(registration_id)
    HostSecretStore().delete(vault.cid, identity)
    try:
        CngSigningKey(key_name(vault.cid, identity)).delete()
    except ContainerError:
        pass
    vault.close()


def test_registered_host_proof_unwraps_mek_after_credential_rotation(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    registration = None
    try:
        registration = vault.register_host("correct horse", recovery)["registration_id"]
        opened = Container._unlock_registered_host(vault.root)
        try:
            assert opened.mek == vault.mek
            assert opened.list_files() == []
        finally:
            opened.close()

        vault.change_password("correct horse", "new password")
        recovery = vault.regenerate_recovery("new password")
        opened = Container._unlock_registered_host(vault.root)
        try:
            assert opened.mek == vault.mek
        finally:
            opened.close()
        password_view = Container.unlock(vault.root, password="new password")
        recovery_view = Container.unlock(vault.root, recovery=recovery)
        password_view.close()
        recovery_view.close()
    finally:
        if registration is not None:
            _cleanup(vault, registration)
        else:
            vault.close()


def test_registered_host_unlock_fails_closed_on_bad_proof_header_and_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    registration = None
    try:
        registration = vault.register_host("correct horse", recovery)["registration_id"]
        header_path = vault.root / "header.json"
        original = header_path.read_bytes()
        with monkeypatch.context() as patch:
            patch.setattr(CngSigningKey, "sign", lambda _self, _message: bytes(64))
            with pytest.raises(ContainerError, match="challenge failed"):
                Container._unlock_registered_host(vault.root)

        damaged = json.loads(original)
        damaged["kdf"]["salt"] = "AAAAAAAAAAAAAAAAAAAAAA=="
        header_path.write_text(json.dumps(damaged))
        with pytest.raises(ContainerError, match="header authentication failed"):
            Container._unlock_registered_host(vault.root)
        header_path.write_bytes(original)

        stripped = json.loads(original)
        del stripped["header_mac_version"]
        del stripped["header_mac"]
        header_path.write_text(json.dumps(stripped))
        with pytest.raises(ContainerError, match="authentication is missing"):
            Container._unlock_registered_host(vault.root)
        with pytest.raises(ContainerError):
            Container.unlock(vault.root, password="correct horse")
        header_path.write_bytes(original)

        HostSecretStore().delete(vault.cid, bytes.fromhex(registration))
        with pytest.raises(ContainerError, match="missing or unreadable"):
            Container._unlock_registered_host(vault.root)
    finally:
        if registration is not None:
            _cleanup(vault, registration)
        else:
            vault.close()
