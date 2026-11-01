import hashlib
import os
import sys

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from secure_pendrive.engine import ContainerError
from secure_pendrive.host_signing import CngSigningKey, HostChallenge, key_name, verify_signature


def test_challenge_binds_container_session_and_nonce():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)
    container_id, session_id = os.urandom(16), os.urandom(16)
    challenge = HostChallenge(container_id, session_id)
    digest = hashlib.sha256(challenge.message).digest()
    der = private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    assert not verify_signature(public, challenge.message, "invalid")
    assert not verify_signature(public, HostChallenge(os.urandom(16), session_id,
                                                       challenge.nonce).message, signature)
    assert not verify_signature(public, HostChallenge(container_id, os.urandom(16),
                                                       challenge.nonce).message, signature)
    assert challenge.verify_once(public, signature)
    assert not challenge.verify_once(public, signature)
    expired = HostChallenge(container_id, session_id)
    expired.issued_at -= 11
    assert not expired.verify_once(public, signature)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG only")
def test_persisted_cng_key_signs_and_reopens():
    name = key_name(os.urandom(16), os.urandom(16))
    key = CngSigningKey(name)
    created = False
    try:
        public = key.create()
        created = True
        assert key.public_key() == public
        with pytest.raises(ContainerError):
            key.create()
        challenge = HostChallenge(os.urandom(16), os.urandom(16))
        signature = CngSigningKey(name).sign(challenge.message)
        assert challenge.verify_once(public, signature)
        assert not verify_signature(public, challenge.message + b"x", signature)
    finally:
        if created:
            key.delete()
    with pytest.raises(ContainerError):
        key.public_key()
