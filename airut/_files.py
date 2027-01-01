# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Durable file writes for runtime state."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


#: Suffix of the temporary files ``write_durably`` renames into place.
TEMP_SUFFIX = ".tmp"


def write_durably(path: Path, text: str) -> None:
    """Replace *path* with *text* so that it survives a crash or power cut.

    Readers, and whoever looks after a crash, see either the old content
    or the new, never a mix or a truncated file.  Once this returns the
    new content is on disk.  The file is readable by its owner only.

    Args:
        path: File to create or replace.  Its directory must exist.
        text: New content.

    Raises:
        OSError: If writing fails.  *path* then keeps its old content,
            unless only the final flush of its directory failed.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, suffix=TEMP_SUFFIX)
    temp = Path(name)
    try:
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        temp.replace(path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    sync_directory(path.parent)


def sync_directory(directory: Path) -> None:
    """Flush *directory*'s entries (renames, deletions) to disk."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
