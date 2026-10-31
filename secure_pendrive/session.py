"""Fail-closed session guard for disappearance or replacement of a container path."""

from __future__ import annotations

import json
from pathlib import Path

from .engine import Container, ContainerError, MAX_HEADER_BYTES, _bounded_bytes


class SessionGuard:
    def __init__(self, container: Container):
        self.container = container
        self.path = Path(container.root).absolute()
        self.root = self.path.resolve(strict=True)
        stat = self.root.stat()
        self.identity = (stat.st_dev, stat.st_ino)
        self.container_id = container.cid.hex()

    def check(self) -> bool:
        """Return False and lock on removal, replacement, or unreadable identity."""
        if self.container.closed:
            return False
        try:
            resolved = self.path.resolve(strict=True)
            stat = resolved.stat()
            if resolved != self.root or (stat.st_dev, stat.st_ino) != self.identity:
                raise ContainerError("Container location changed")
            header = json.loads(_bounded_bytes(self.path / "header.json", MAX_HEADER_BYTES))
            if header.get("container_id") != self.container_id:
                raise ContainerError("Container identity changed")
            return True
        except Exception:
            self.container.close()
            return False
