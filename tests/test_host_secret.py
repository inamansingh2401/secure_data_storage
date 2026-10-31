import os
import sys

import pytest

from secure_pendrive.engine import ContainerError
from secure_pendrive.host_secret import HostSecretStore, protect_secret, unprotect_secret


pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI only")


def test_dpapi_host_secret_is_bound_to_container_and_registration():
    container_id = os.urandom(16)
    registration_id = os.urandom(16)
    secret = os.urandom(32)
    blob = protect_secret(container_id, registration_id, secret)
    assert secret not in blob
    assert unprotect_secret(container_id, registration_id, blob) == secret
    with pytest.raises(ContainerError):
        unprotect_secret(os.urandom(16), registration_id, blob)
    with pytest.raises(ContainerError):
        unprotect_secret(container_id, os.urandom(16), blob)
    damaged = bytearray(blob)
    damaged[-1] ^= 1
    with pytest.raises(ContainerError):
        unprotect_secret(container_id, registration_id, bytes(damaged))


def test_host_secret_store_stays_in_local_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    store = HostSecretStore()
    container_id = os.urandom(16)
    registration_id = os.urandom(16)
    secret = os.urandom(32)
    store.save(container_id, registration_id, secret)
    assert store.root.parent == tmp_path / "SecurePendrivePrototype"
    assert store.load(container_id, registration_id) == secret
    with pytest.raises(ContainerError, match="already exists"):
        store.save(container_id, registration_id, secret)
    assert store.load(container_id, registration_id) == secret
