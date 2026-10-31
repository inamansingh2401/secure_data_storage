"""PyInstaller entry point for the desktop prototype."""

import sys

from secure_pendrive.desktop import main


if __name__ == "__main__":
    raise SystemExit(0 if "--self-test" in sys.argv else main())
