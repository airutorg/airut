# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for durable file writes."""

import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from airut._files import write_durably


def test_creates_and_replaces(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    write_durably(path, "one")
    write_durably(path, "två")
    assert path.read_text(encoding="utf-8") == "två"
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.iterdir()) == [path]


def test_failure_keeps_old_content(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    write_durably(path, "old")
    with (
        patch("airut._files.os.fsync", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        write_durably(path, "new")
    assert path.read_text() == "old"
    assert list(tmp_path.iterdir()) == [path]


def test_flushes_content_then_rename(tmp_path: Path) -> None:
    """Without either flush, a power cut could undo or empty the file."""
    path = tmp_path / "state.json"
    flushed: list[tuple[str, bool]] = []

    def fsync(fd: int) -> None:
        is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
        flushed.append(("directory" if is_dir else "file", path.exists()))

    with patch("airut._files.os.fsync", side_effect=fsync):
        write_durably(path, "text")

    assert flushed == [("file", False), ("directory", True)]
