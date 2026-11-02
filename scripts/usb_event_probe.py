"""Observe real Windows volume arrival/removal events without writing to USB."""

from __future__ import annotations

import argparse
import sys

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QApplication, QWidget

from secure_pendrive.device_events import WindowsVolumeFilter


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("drive", help="Drive letter to watch, for example F")
    parser.add_argument("--seconds", type=int, default=90)
    args = parser.parse_args()
    letter = args.drive.upper().rstrip(":\\")
    if sys.platform != "win32" or len(letter) != 1 or not letter.isalpha() or not 1 <= args.seconds <= 300:
        parser.error("Pass one Windows drive letter and a 1–300 second duration")

    app = QApplication([])
    observed = []

    def on_event(action: str, drives: frozenset[str]) -> None:
        if letter in drives:
            observed.append(action)
            print(f"EVENT {action} {letter}:", flush=True)
            if "removal" in observed and "arrival" in observed:
                app.quit()

    monitor = WindowsVolumeFilter(on_event)
    app.installNativeEventFilter(monitor)
    window = QWidget()
    window.setWindowFlags(Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
    window.setWindowOpacity(0.0)
    window.resize(1, 1)
    window.move(-10000, -10000)
    window.show()
    print(f"READY watching {letter}: for removal and arrival", flush=True)
    QTimer.singleShot(args.seconds * 1000, app.quit)
    app.exec()
    print("RESULT " + ",".join(observed), flush=True)
    return 0 if "removal" in observed and "arrival" in observed else 2


if __name__ == "__main__":
    raise SystemExit(main())
