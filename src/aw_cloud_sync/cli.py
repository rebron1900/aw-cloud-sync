"""Installed command line entry point: ``aw-cloud-sync <command>``.

``service.main`` owns the runtime commands (serve, sync, reconcile, status,
digest-token). This module adds the two operational commands that replace
ad-hoc copying of SQLite files, and it exists so ``pyproject.toml``'s console
script points at a real module: it used to name ``aw_cloud_sync.cli``, which was
absent, so ``pip install`` produced an executable that failed on every call.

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
OPERATIONS = ("backup", "checkpoint")

DESCRIPTION = (
    "ActivityWatch cloud projection: durable ingress, rebuildable AW projection "
    "and the operations that go with them.\n\n"
    "runtime: serve, serve-api, sync, reconcile, status, digest-token\n"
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
    return cmd_checkpoint(cfg, args.mode)


if __name__ == "__main__":
    sys.exit(main())
