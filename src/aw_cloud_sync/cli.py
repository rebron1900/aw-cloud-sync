"""Installed command line entry point: ``aw-cloud-sync <command>``.

``service.main`` owns the runtime commands (serve-r5, status, digest-token).
This module adds the operational commands that replace ad-hoc copying of
SQLite files, so ``pip install`` always ships a working entry point.

Every command works on the same configuration file and ``AWCS_*`` overrides as
the service, so an operator never has to restate paths.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .ledger import CHECKPOINT_MODES
from .service import ConfigError, cmd_backup, cmd_checkpoint, load_config
from .service import main as service_main

#: Commands implemented here rather than in ``service``.
OPERATIONS = ("backup", "checkpoint", "key", "device")

DESCRIPTION = (
    "ActivityWatch cloud projection: durable ingress, rebuildable AW projection "
    "and the operations that go with them.\n\n"
    "runtime: serve-r5, status, digest-token\n"
    "operations: backup, checkpoint"
)

EPILOG = """\
backup takes no projector lock: it is a read-only, atomic copy made through
SQLite's backup API, so it is safe while the service is running. checkpoint
folds a write-ahead log back into the main database file and also runs online.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aw-cloud-sync", description=DESCRIPTION,
                                     epilog=EPILOG,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", default=None, help="path to the JSON configuration")
    sub = parser.add_subparsers(dest="command", required=True)
    backup = sub.add_parser("backup", help="consistent online copy of every state database")
    backup.add_argument("--out", default=None,
                        help="target directory (default: <data_dir>/backup-<UTC timestamp>)")
    backup.add_argument("--config", default=argparse.SUPPRESS,
                        help="path to the JSON configuration")
    for name, text in (
            ("key", "manage API keys (issue / list / revoke)"),
            ("device", "alias of 'key' (a device label) for older installs")):
        group = sub.add_parser(name, help=text)
        group.add_argument("--config", default=argparse.SUPPRESS,
                           help="path to the JSON configuration")
        group_sub = group.add_subparsers(dest="key_command", required=True)
        group_sub.add_parser("list", help="list keys, their device binding and origin")
        add = group_sub.add_parser("add", help="issue a key and print it once")
        add.add_argument("label")
        add.add_argument("--device", default=None,
                         help="bind the key to one device id (default: free key)")
        revoke = group_sub.add_parser("revoke", help="delete an issued key")
        revoke.add_argument("label")
    checkpoint = sub.add_parser("checkpoint", help="fold the write-ahead log into the main file")
    checkpoint.add_argument("--mode", default="TRUNCATE", choices=CHECKPOINT_MODES,
                            help="checkpoint mode (default TRUNCATE: leaves an empty -wal)")
    checkpoint.add_argument("--config", default=argparse.SUPPRESS,
                            help="path to the JSON configuration")
    return parser


def _is_operation(argv: list[str]) -> bool:
    """True when this invocation belongs to the operational parser.

    Checked before parsing so ``--config <path> backup`` and ``backup`` route
    identically, and every runtime command falls through to ``service.main``
    with its own parser, errors and exit codes untouched.
    """
    return any(token in OPERATIONS for token in argv)


def cmd_key(cfg, args) -> int:
    """Issue, list and revoke API keys.

    A key is a token, not a device id: `key add laptop` issues a free key, and
    `key add laptop --device laptop` binds it to that device id. The token is
    printed once; only its SHA-256 is stored.
    """
    from .receiver import DeviceAuth

    try:
        auth = DeviceAuth(cfg.devices, auto_enroll=False,
                          devices_path=cfg.devices_path, allow_empty=True)
    except ValueError as exc:
        print(f"cannot load keys: {exc}", file=sys.stderr)
        return 2
    if args.key_command == "list":
        rows = auth.listing()
        if not rows:
            print("no keys; add one with: aw-cloud-sync key add <label>")
            return 0
        for row in rows:
            bound = row["device"] or "-"
            print(f"{row['label']}\t{row['source']}\t{bound}\t{row['created'] or '-'}")
        return 0
    if args.key_command == "add":
        try:
            token = auth.issue(args.label, args.device)
        except ValueError as exc:
            print(f"cannot issue: {exc}", file=sys.stderr)
            return 2
        print(f"key:    {args.label}")
        print(f"device: {args.device or '(free: any device id)'}")
        print(f"token:  {token}")
        print("Store it now: only its hash is kept, so it cannot be shown again.")
        return 0
    try:
        removed = auth.revoke(args.label)
    except ValueError as exc:
        print(f"cannot revoke: {exc}", file=sys.stderr)
        return 2
    print("revoked" if removed else "not found")
    return 0 if removed else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        # Bare help documents both command families; "<command> --help" keeps
        # its own parser so the runtime help stays exactly what service prints.
        build_parser().parse_args(argv)
    if any(token in ("--version", "-V") for token in argv):
        print(f"aw-cloud-sync {__version__}")
        return 0
    if not _is_operation(argv):
        return service_main(argv or None)
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(getattr(args, "config", None))
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    if args.command == "backup":
        return cmd_backup(cfg, args.out)
    if args.command in ("key", "device"):
        return cmd_key(cfg, args)
    return cmd_checkpoint(cfg, args.mode)


if __name__ == "__main__":
    sys.exit(main())
