"""Fail-closed session guard for disappearance or replacement of a container path."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from .engine import Container, ContainerError, MAX_HEADER_BYTES, _bounded_bytes


def _is_reparse_point(path: Path) -> bool:
    """Reject junctions as well as symlinks on supported Python versions."""
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    return (path.is_symlink() or
            bool(getattr(path, "is_junction", lambda: False)()) or
            bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)))


class SessionGuard:
    def __init__(self, container: Container):
        self.container = container
        self.path = Path(container.root).absolute()
        if _is_reparse_point(self.path):
            raise ContainerError("Container directory is a reparse point")
        self.root = self.path.resolve(strict=True)
        stat = self.root.stat()
        self.identity = (stat.st_dev, stat.st_ino)
        self.chunks_path = self.path / "chunks"
        if _is_reparse_point(self.chunks_path):
            raise ContainerError("Chunks directory is a reparse point")
        self.chunks = self.chunks_path.resolve(strict=True)
        chunks_stat = self.chunks.stat()
        self.chunks_identity = (chunks_stat.st_dev, chunks_stat.st_ino)
        self.container_id = container.cid.hex()

    def check(self) -> bool:
        """Return False and lock on removal, replacement, or unreadable identity."""
        if self.container.closed:
            return False
        try:
            if _is_reparse_point(self.path) or _is_reparse_point(self.chunks_path):
                raise ContainerError("Container directory changed")
            resolved = self.path.resolve(strict=True)
            stat = resolved.stat()
            if resolved != self.root or (stat.st_dev, stat.st_ino) != self.identity:
                raise ContainerError("Container location changed")
            chunks = self.chunks_path.resolve(strict=True)
            chunks_stat = chunks.stat()
            if chunks != self.chunks or (chunks_stat.st_dev, chunks_stat.st_ino) != self.chunks_identity:
                raise ContainerError("Chunks directory changed")
            header = json.loads(_bounded_bytes(self.path / "header.json", MAX_HEADER_BYTES))
            if header.get("container_id") != self.container_id:
                raise ContainerError("Container identity changed")
            return True
        except Exception:
            self.container.close()
            return False
