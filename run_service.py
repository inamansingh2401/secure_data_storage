"""Frozen entry point for the prototype Windows device notification service."""

from __future__ import annotations

import sys

import servicemanager

from secure_pendrive.service_protocol import event_message, parse_event_message
from secure_pendrive.windows_service import SecurePendriveService


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        if parse_event_message(event_message("removal")) != "removal":
            return 1
        if "PySide6" in sys.modules or "secure_pendrive.engine" in sys.modules:
            return 1
        return 0
    if len(sys.argv) == 1 and getattr(sys, "frozen", False):
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SecurePendriveService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        from secure_pendrive.windows_service import main as service_command

        service_command()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
