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
    if sys.argv[1:] == ["--self-test"]:
        raise SystemExit(self_test())
    if sys.argv[1:] in (["--authorize-uninstall"],
                        ["--authorize-uninstall", "--noninteractive"]):
        from secure_pendrive.uninstall_guard import authorize_uninstall

        raise SystemExit(authorize_uninstall(noninteractive="--noninteractive" in sys.argv))
    raise SystemExit(main())
