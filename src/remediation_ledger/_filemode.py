"""Rewrite a file through a temporary sibling without losing its permission bits.

Every save writes a new file and renames it over the old one, so a new file would
get the process's default permissions and a ``chmod 600`` an operator applied to
the old one would be undone by the next cycle. :func:`open_like` creates the
temporary file with the old file's permission bits instead (and never with more
than they allow, even for an instant). A leftover temporary file from a save that
was killed is removed first and never reused: it would keep its own bits, which may
be wider, and an unreadable leftover would make the next save fail.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import IO, Any

__all__ = ["open_like"]


def _existing_mode(path: Path) -> int | None:
    """The permission bits of ``path``, or ``None`` when it does not exist."""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return None  # any other error (ESTALE, EIO, EACCES) propagates: the save fails and is retried, the file is not widened


def open_like(tmp_path: Path, like: Path, *, binary: bool) -> IO[Any]:
    """Create ``tmp_path`` for writing, with the permission bits of ``like`` when it exists.

    When ``like`` does not exist the file gets the process's default permissions, as
    ``open(tmp_path, "w")`` would give it. The temporary file is created already
    restricted to ``like``'s bits (the umask can only narrow them), and set to them
    exactly afterwards where the file system allows a ``chmod``, so it is never readable
    by more users than the file it replaces. A file system that refuses the ``chmod``
    keeps the bits the file was created with, and the write goes on.
    """
    mode = _existing_mode(like)
    tmp_path.unlink(missing_ok=True)  # a leftover from a killed save would keep its own, possibly wider, bits
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp_path, flags, 0o666 if mode is None else mode)
    try:
        if mode is not None:
            try:
                os.chmod(tmp_path, mode)  # sets the bits exactly when the umask narrowed them
            except OSError:
                pass  # created with these bits already (the umask can only narrow them); never fail a save for this
        return os.fdopen(fd, "wb") if binary else os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
