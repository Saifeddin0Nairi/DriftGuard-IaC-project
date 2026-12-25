"""Only one DriftGuard command works on the lab at a time.

Without this, "watch" could look at the lab in the middle of a deployment or a repair, and
raise a false alert. The operating system releases the lock when the program ends, even
after a crash, so a forgotten lock can never block the next command.
"""
from __future__ import annotations

import os
import time
from contextlib import contextmanager

from .settings import DriftGuardError, Settings


def _try(file) -> bool:
    try:
        if os.name == "nt":
            import msvcrt
            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


@contextmanager
def only_one(settings: Settings, patience: float = 600):
    """Wait until the other command has finished, then keep the lab for this one."""
    settings.data.mkdir(parents=True, exist_ok=True)
    with (settings.data / "lab.lock").open("a+b") as file:
        limit = time.monotonic() + patience
        while not _try(file):
            if time.monotonic() > limit:
                raise DriftGuardError("Another DriftGuard command is still working on the lab")
            time.sleep(0.2)
        yield  # closing the file releases the lock
