"""Work out what a folder import would add, without following links."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

_LINK_TAGS = {getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
              getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)}


@dataclass
class ImportPlan:
    files: list[tuple[Path, str]] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def _is_link(path: Path) -> bool:
    """True for symlinks and junctions, but not for OneDrive placeholders."""
    details = path.lstat()
    return stat.S_ISLNK(details.st_mode) or getattr(details, "st_reparse_tag", 0) in _LINK_TAGS


def plan_folder(source: str | Path, vault_root: Path, progress=None) -> ImportPlan:
    """List every file and folder below source, named relative to its parent.

    The open vault is left out, so a whole USB drive can be selected.
    """
    source = Path(source)
    top = source.name or f"Drive {source.drive.rstrip(':')}".strip()
    plan = ImportPlan()
    pending = [(source, top)]
    while pending:
        folder, name = pending.pop()
        if progress is not None:
            progress(0, 1)  # Lets a long scan be cancelled.
        try:
            if folder.samefile(vault_root):
                plan.skipped.append((name, "this is the open vault"))
                continue
            entries = sorted(os.listdir(folder))
        except OSError as exc:
            plan.skipped.append((name, exc.strerror or str(exc)))
            continue
        plan.folders.append(name)
        for entry in entries:
            path, child = folder / entry, f"{name}/{entry}"
            try:
                if _is_link(path):
                    plan.skipped.append((child, "links are not followed"))
                elif path.is_dir():
                    pending.append((path, child))
                elif path.is_file():
                    plan.files.append((path, child))
                else:
                    plan.skipped.append((child, "not an ordinary file"))
            except OSError as exc:
                plan.skipped.append((child, exc.strerror or str(exc)))
    plan.folders.sort()
    plan.files.sort(key=lambda item: item[1])
    return plan
