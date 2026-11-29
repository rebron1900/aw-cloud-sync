"""Cross-platform single-instance lock for the data directory.

POSIX uses ``flock``; Windows uses ``msvcrt.locking`` on the first byte. The
service holds this lock for the whole run, so two replicas cannot interleave
writes into the same ledger.
"""
from __future__ import annotations

import os
from pathlib import Path

if os.name != "nt":  # pragma: no cover - the branch itself is trivial
    import fcntl


class LockUnavailable(RuntimeError):
    """Another process already holds this lock."""


class ProcessLock:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._handle = None
        self._windows = os.name == "nt"

    def _lock(self, handle, *, unlock: bool = False) -> None:
        if self._windows:  # pragma: no cover - exercised on Windows only
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(),
                           msvcrt.LK_UNLCK if unlock else msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(handle.fileno(),
                        fcntl.LOCK_UN if unlock else fcntl.LOCK_EX | fcntl.LOCK_NB)

    def __enter__(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "a+")
        try:
            self._lock(self._handle)
        except OSError:
            self._handle.close()
            self._handle = None
            raise LockUnavailable(
                f"another process holds {self.path}") from None
        return self

    def __exit__(self, *_exc):
        if self._handle is not None:
            try:
                self._lock(self._handle, unlock=True)
            finally:
                self._handle.close()
                self._handle = None
        return False
