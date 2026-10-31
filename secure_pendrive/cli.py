"""Minimal CLI for the experimental storage prototype."""

import argparse
import getpass
import sys

from .engine import Container, ContainerError


def main(argv=None):
    parser = argparse.ArgumentParser(description="Secure Pendrive experimental container; do not use for valuable data")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("init", "list", "import", "export", "change-password", "regenerate-recovery"):
        p = sub.add_parser(command)
        p.add_argument("container")
        if command == "import":
            p.add_argument("source")
            p.add_argument("--name")
        if command == "export":
            p.add_argument("name")
            p.add_argument("destination")
    args = parser.parse_args(argv)
    try:
        password = getpass.getpass("Password: ")
        if args.command == "init":
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise ContainerError("Passwords do not match")
            _, recovery = Container.create(args.container, password)
            print("Recovery key (save it securely; it will not be shown again):")
            print(recovery)
            return 0
        container = Container.unlock(args.container, password=password)
        if args.command == "list":
            for name in container.list_files():
                print(name)
        elif args.command == "import":
            container.import_file(args.source, args.name)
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
        return 0
    except ContainerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
