"""PyInstaller entry point for the desktop prototype."""

import sys

from secure_pendrive.desktop import main


def self_test() -> int:
    # Keep the Windows host backend in the frozen package while unlock is gated.
    from secure_pendrive.host_secret import HostSecretStore  # noqa: F401
    from secure_pendrive.host_signing import CngSigningKey  # noqa: F401
    from secure_pendrive.service_ipc import ServiceEventServer  # noqa: F401
    return 0


if __name__ == "__main__":
    raise SystemExit(self_test() if "--self-test" in sys.argv else main())
