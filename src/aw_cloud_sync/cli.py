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
OPERATIONS = ("backup", "checkpoint", "device")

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
    device = sub.add_parser("device", help="manage device API keys (issue / list / revoke)")
    device.add_argument("--config", default=argparse.SUPPRESS,
                        help="path to the JSON configuration")
    device_sub = device.add_subparsers(dest="device_command", required=True)
    device_sub.add_parser("list", help="list devices and where each key came from")
    device_add = device_sub.add_parser("add", help="issue a new key and print it once")
    device_add.add_argument("device_id")
    device_revoke = device_sub.add_parser("revoke", help="delete an issued key")
    device_revoke.add_argument("device_id")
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


def cmd_device(cfg, args) -> int:
    """Issue, list and revoke device API keys.

    The token is printed once at issue time; only its SHA-256 is stored, so a
    lost key is revoked and re-issued rather than recovered.
    """
    from .receiver import DeviceAuth

    try:
        auth = DeviceAuth(cfg.devices, auto_enroll=False,
                          devices_path=cfg.devices_path, allow_empty=True)
    except ValueError as exc:
        print(f"cannot load devices: {exc}", file=sys.stderr)
        return 2
    if args.device_command == "list":
        rows = auth.listing()
        if not rows:
            print("no devices; add one with: aw-cloud-sync device add <device-id>")
            return 0
        for row in rows:
            print(f"{row['device']}\t{row['source']}\t{row['created'] or '-'}")
        return 0
    if args.device_command == "add":
        try:
            token = auth.issue(args.device_id)
        except ValueError as exc:
            print(f"cannot issue: {exc}", file=sys.stderr)
            return 2
        print(f"device: {args.device_id}")
        print(f"token:  {token}")
        print("Store it now: only its hash is kept, so it cannot be shown again.")
        return 0
    try:
        removed = auth.revoke(args.device_id)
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
    if args.command == "device":
        return cmd_device(cfg, args)
    return cmd_checkpoint(cfg, args.mode)


if __name__ == "__main__":
    sys.exit(main())
