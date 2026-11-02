"""Exercise frozen uninstall authorization with a disposable removable vault."""

from __future__ import annotations

import argparse
import secrets
import subprocess
import tempfile
from pathlib import Path

from secure_pendrive.engine import Container, ContainerError
from secure_pendrive.host_binding import HostBindingStore, binding_for
from secure_pendrive.host_secret import HostSecretStore
from secure_pendrive.host_signing import CngSigningKey, key_name
from secure_pendrive.uninstall_guard import revoke_bound_host

from .physical_usb_smoke import _MARKER, _PREFIX, _cleanup, _removable_root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("drive", help="Mounted removable drive root, for example F:\\")
    parser.add_argument("installed_app", type=Path, help="Installed SecurePendrivePrototype.exe")
    args = parser.parse_args()
    root = _removable_root(args.drive)
    if not args.installed_app.is_file():
        raise RuntimeError("The installed desktop executable is missing")
    store = HostBindingStore()
    if store.bindings(strict=True):
        raise RuntimeError("Use a Windows profile without existing host bindings for this probe")
    token = secrets.token_hex(16)
    folder = root / (_PREFIX + token)
    folder.mkdir()
    (folder / _MARKER).write_text(token, encoding="ascii")
    vault = None
    registration_id = None
    binding = None
    try:
        with tempfile.TemporaryDirectory() as local:
            password = secrets.token_urlsafe(10)[:16]
            vault, recovery = Container.create(folder / "vault", password)
            source = Path(local) / "sample.bin"
            source.write_bytes(secrets.token_bytes(1024))
            vault.import_file(source, "sample.bin")
            registration = vault.register_host(password, recovery)
            registration_id = bytes.fromhex(registration["registration_id"])
            binding = binding_for(vault)
            store.save(binding)
            vault.close()
            vault = None

            denied = subprocess.run([str(args.installed_app), "--authorize-uninstall", "--noninteractive"],
                                    timeout=45, check=False)
            if denied.returncode == 0:
                raise RuntimeError("Frozen app allowed unattended uninstall with a registered host")
            revoke_bound_host(binding, folder / "vault", password, recovery)
            allowed = subprocess.run([str(args.installed_app), "--authorize-uninstall", "--noninteractive"],
                                     timeout=45, check=False)
            if allowed.returncode != 0:
                raise RuntimeError("Frozen app refused uninstall after host revocation")
            opened = Container.unlock(folder / "vault", password=password)
            try:
                output = Path(local) / "opened.bin"
                opened.read_file("sample.bin", output)
                if output.read_bytes() != source.read_bytes():
                    raise RuntimeError("Vault file changed during host revocation")
            finally:
                opened.close()
            print("PASS: frozen uninstall gate refused a bound host, accepted revocation, and preserved vault data")
            return 0
    finally:
        if vault is not None:
            vault.close()
        if registration_id is not None and binding is not None:
            store.delete(binding.container_id)
            HostSecretStore().delete(bytes.fromhex(binding.container_id), registration_id)
            try:
                CngSigningKey(key_name(bytes.fromhex(binding.container_id), registration_id)).delete()
            except ContainerError:
                pass
        _cleanup(folder, root, token)


if __name__ == "__main__":
    raise SystemExit(main())
