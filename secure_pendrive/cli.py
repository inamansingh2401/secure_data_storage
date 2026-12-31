"""Minimal CLI for the experimental storage prototype."""

import argparse
import getpass
import sys
from pathlib import Path

from .engine import Container, ContainerError


def main(argv=None):
    parser = argparse.ArgumentParser(description="Secure Pendrive experimental container; do not use for valuable data")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("init", "list", "import", "import-folder", "export", "change-password", "reset-password", "regenerate-recovery",
                    "mkdir", "rename", "trash", "list-trash", "restore", "delete-permanently", "empty-trash", "versions", "restore-version",
                    "verify", "backup", "restore-backup", "register-host", "revoke-host"):
        p = sub.add_parser(command)
        p.add_argument("container")
        if command == "import-folder":
            p.add_argument("source")
        if command == "import":
            p.add_argument("source")
            p.add_argument("--name")
        if command == "export":
            p.add_argument("name")
            p.add_argument("destination")
        if command in ("mkdir", "trash", "versions"):
            p.add_argument("path")
        if command == "rename":
            p.add_argument("old")
            p.add_argument("new")
        if command in ("restore", "delete-permanently"):
            p.add_argument("item_id")
        if command == "restore-version":
            p.add_argument("path")
            p.add_argument("history_index", type=int)
        if command in ("backup", "restore-backup"):
            p.add_argument("destination")
    args = parser.parse_args(argv)
    try:
        if args.command == "reset-password":
            recovery = getpass.getpass("Recovery key: ")
            container = Container.unlock(args.container, recovery=recovery)
            new = getpass.getpass("New password: ")
            if new != getpass.getpass("Confirm new password: "):
                raise ContainerError("Passwords do not match")
            container.reset_password(recovery, new)
            print("New password set; the recovery key still works")
            return 0
        password = getpass.getpass("Password: ")
        if args.command == "init":
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise ContainerError("Passwords do not match")
            _, recovery = Container.create(args.container, password)
            print("Recovery key (save it securely; it will not be shown again):")
            print(recovery)
            return 0
        if args.command == "restore-backup":
            recovery = getpass.getpass("Recovery key: ")
            Container.restore_backup(args.container, args.destination, password, recovery)
            return 0
        container = Container.unlock(args.container, password=password)
        if container.index_damaged:
            print("Warning: one index copy is damaged; the most recent changes may be missing", file=sys.stderr)
        if args.command == "list":
            for name in container.list_folders():
                print(name + "/")
            for name in container.list_files():
                print(name)
        elif args.command == "import":
            container.import_file(args.source, args.name)
        elif args.command == "import-folder":
            from .bulk_import import plan_folder

            source = Path(args.source).resolve(strict=True)
            plan = plan_folder(source, container.root)
            missed = plan.skipped + container.import_files(plan.files, plan.folders)
            for name, reason in missed:
                print(f"Left out {name}: {reason}", file=sys.stderr)
            print(f"Imported {source.name or source}")
            return 1 if missed else 0
        elif args.command == "export":
            # The password used to unlock is required for each separate invocation.
            container.read_file(args.name, args.destination)
        elif args.command == "change-password":
            new = getpass.getpass("New password: ")
            confirm = getpass.getpass("Confirm new password: ")
            if new != confirm:
                raise ContainerError("Passwords do not match")
            container.change_password(password, new)
        elif args.command == "regenerate-recovery":
            print("New recovery key (the previous key no longer opens the current container):")
            print(container.regenerate_recovery(password))
        elif args.command == "mkdir":
            container.create_folder(args.path)
        elif args.command == "rename":
            container.rename_file(args.old, args.new)
        elif args.command == "trash":
            print(container.move_to_trash(args.path))
        elif args.command == "list-trash":
            for item_id, path in container.list_trash().items():
                print(f"{item_id}  {path}")
        elif args.command == "restore":
            print(container.restore_from_trash(args.item_id))
        elif args.command in ("delete-permanently", "empty-trash"):
            items = container.list_trash()
            chosen = list(items) if args.command == "empty-trash" else [args.item_id]
            if not chosen:
                print("Recycle Bin is already empty")
                return 0
            for item_id in chosen:
                print(items.get(item_id, item_id))
            if input("Permanently delete the above? This cannot be undone. Type DELETE: ") != "DELETE":
                raise ContainerError("Nothing was deleted")
            print(f"Freed {container.delete_from_trash(*chosen)} bytes")
        elif args.command == "versions":
            print(container.version_count(args.path))
        elif args.command == "restore-version":
            container.restore_version(args.path, args.history_index)
        elif args.command == "verify":
            container.verify()
            if container.index_damaged:
                raise ContainerError("Files verified, but one index copy is damaged")
            print("Current committed files and versions verified")
        elif args.command == "backup":
            container.create_backup(args.destination)
        elif args.command == "register-host":
            from .host_binding import HostBindingStore, binding_for, removable_volume_guid

            location = Path(args.container).resolve(strict=True)
            if not location.drive or removable_volume_guid(location.drive[0]) is None:
                raise ContainerError("Trusted-host registration requires a mounted removable USB container")
            recovery = getpass.getpass("Recovery key: ")
            container.register_host(password, recovery)
            HostBindingStore().save(binding_for(container))
            print("Trusted host registered and bound to this USB volume")
        elif args.command == "revoke-host":
            recovery = getpass.getpass("Recovery key: ")
            if container.revoke_host(password, recovery):
                print("Trusted host revoked from the current vault state; encrypted files preserved")
            else:
                print("Credentials verified; no trusted host is registered")
        return 0
    except (ContainerError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
