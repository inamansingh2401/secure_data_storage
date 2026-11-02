"""Observe actual SCM-service USB signals in the signed-in user's app session."""

from __future__ import annotations

import argparse

from PySide6.QtCore import QCoreApplication, QTimer

from secure_pendrive.service_ipc import ServiceEventServer, running_service_pid


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 300:
        parser.error("Duration must be 1–300 seconds")
    pid = running_service_pid()
    if pid is None:
        raise RuntimeError("Secure Pendrive service is not running")
    app = QCoreApplication([])
    server = ServiceEventServer()
    if not server.available:
        raise RuntimeError("Could not listen on the restricted user-session pipe")
    events = []

    def on_event(action: str) -> None:
        events.append(action)
        print(f"SERVICE EVENT {action}", flush=True)
        if "removal" in events and "arrival" in events:
            app.quit()

    server.device_event.connect(on_event)
    print(f"READY: listening for service process {pid} USB events", flush=True)
    QTimer.singleShot(args.seconds * 1000, app.quit)
    app.exec()
    server.close()
    print("RESULT " + ",".join(events), flush=True)
    return 0 if "removal" in events and "arrival" in events else 2


if __name__ == "__main__":
    raise SystemExit(main())
