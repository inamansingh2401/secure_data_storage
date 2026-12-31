"""Remember vaults that were locked on purpose on a trusted laptop.

After a manual or inactivity lock, the trusted-laptop button must not reopen the
vault without a credential. Reconnecting the drive clears this. It is an app
policy for unattended laptops, not a defence against software running as the user.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_CONTAINER_ID = re.compile(r"[0-9a-f]{32}\Z")


class LockMarkers:
    def __init__(self, root: Path | None = None):
        local = os.environ.get("LOCALAPPDATA")
        if root is None and local:
            root = Path(local) / "SecurePendrivePrototype" / "locked"
        self.root = root
        self._session: set[str] = set()

    def _path(self, container_id: str) -> Path | None:
        if self.root is None or not _CONTAINER_ID.fullmatch(container_id):
            return None
        return self.root / container_id

    def add(self, container_id: str) -> None:
        self._session.add(container_id)
        path = self._path(container_id)
        if path is not None:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            except OSError:
                pass  # The in-memory marker still covers this run.

    def discard(self, container_id: str) -> None:
        self._session.discard(container_id)
        path = self._path(container_id)
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass  # Fails safe: the next unlock asks for a credential.

    def contains(self, container_id: str) -> bool:
        path = self._path(container_id)
        return container_id in self._session or (path is not None and path.exists())
