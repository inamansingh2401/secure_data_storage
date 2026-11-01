import hashlib
import json
import os
import sys

import pytest

from secure_pendrive import engine
from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, HostChallenge, key_name


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG and DPAPI only")
def test_host_registration_replacement_and_credential_binding(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "profile"))
    vault, recovery = Container.create(tmp_path / "vault", "correct horse")
    store = HostSecretStore()
    registrations = []
    try:
        with pytest.raises(ContainerError):
            vault.register_host("wrongpass123", recovery)
        with pytest.raises(ContainerError):
            vault.register_host("correct horse", "wrong")
        assert "host" not in vault.header

        first = vault.register_host("correct horse", recovery)
        registrations.append(first["registration_id"])
        host = vault.header["host"]
        public_key = engine._un64(host["public_key"])
        assert first["fingerprint"] == hashlib.sha256(public_key).hexdigest()
        first_id = bytes.fromhex(first["registration_id"])
        secret = store.load(vault.cid, first_id)
        assert engine._open(secret, vault.cid, "host", host["envelope"],
                            engine._encode(engine._host_identity(host))) == vault.mek
        challenge = HostChallenge(vault.cid, os.urandom(16))
        signature = CngSigningKey(key_name(vault.cid, first_id)).sign(challenge.message)
        assert challenge.verify_once(public_key, signature)
        assert Container.unlock(vault.root, password="correct horse").mek == vault.mek
        assert Container.unlock(vault.root, recovery=recovery).mek == vault.mek

        vault.change_password("correct horse", "new password")
        updated_recovery = vault.regenerate_recovery("new password")
        with pytest.raises(ContainerError):
            vault.register_host("new password", recovery)
        second = vault.register_host("new password", updated_recovery)
        registrations.append(second["registration_id"])
        assert second["registration_id"] != first["registration_id"]
        with pytest.raises(ContainerError):
            store.load(vault.cid, first_id)
        with pytest.raises(ContainerError):
            CngSigningKey(key_name(vault.cid, first_id)).public_key()
        assert Container.unlock(vault.root, password="new password").mek == vault.mek
        assert Container.unlock(vault.root, recovery=updated_recovery).mek == vault.mek

        header_path = vault.root / "header.json"
        tampered = json.loads(header_path.read_text())
        envelope_id = tampered["host"]["envelope"]["id"]
        tampered["host"]["envelope"]["id"] = ("f" if envelope_id[0] != "f" else "e") + envelope_id[1:]
        header_path.write_text(json.dumps(tampered))
        with pytest.raises(ContainerError):
            Container.unlock(vault.root, password="new password")
        with pytest.raises(ContainerError):
            Container.unlock(vault.root, recovery=updated_recovery)
    finally:
        vault.close()
        for registration in registrations:
            registration_id = bytes.fromhex(registration)
            store.delete(vault.cid, registration_id)
            try:
                CngSigningKey(key_name(vault.cid, registration_id)).delete()
            except ContainerError:
                pass
