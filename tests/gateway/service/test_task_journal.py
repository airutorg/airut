# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for the journal of unfinished tasks."""

from pathlib import Path
from unittest.mock import patch

from airut.gateway.service.task_journal import TaskJournal, TaskRecord


def _record(task_id: str = "t1", recorded_at: float = 1.0) -> TaskRecord:
    return TaskRecord(
        task_id=task_id,
        repo_id="test",
        channel="email",
        raw_message={"email": "data"},
        recorded_at=recorded_at,
    )


def test_changes_survive_a_restart(tmp_path: Path) -> None:
    journal = TaskJournal(tmp_path / "tasks")
    journal.add(_record())
    journal.set_authenticated("t1", {"to": "a"}, None)
    journal.set_conversation("t1", "abc12345")
    journal.set_started("t1")

    (record,) = TaskJournal(tmp_path / "tasks").load()

    assert record == TaskRecord(
        task_id="t1",
        repo_id="test",
        channel="email",
        reply_context={"to": "a"},
        conversation_id="abc12345",
        started=True,
        recorded_at=1.0,
    )
    journal.set_notice(record, "Restarted.")
    (record,) = TaskJournal(tmp_path / "tasks").load()
    assert record.notice == "Restarted."


def test_removed_tasks_are_forgotten(tmp_path: Path) -> None:
    journal = TaskJournal(tmp_path)
    journal.add(_record())
    journal.remove("t1")
    journal.remove("t1")
    journal.set_started("t1")  # Must not bring it back
    assert TaskJournal(tmp_path).load() == []


def test_load_is_ordered_by_age(tmp_path: Path) -> None:
    journal = TaskJournal(tmp_path)
    journal.add(_record("new", recorded_at=2.0))
    journal.add(_record("old", recorded_at=1.0))
    assert [r.task_id for r in TaskJournal(tmp_path).load()] == ["old", "new"]


def test_load_without_directory(tmp_path: Path) -> None:
    assert TaskJournal(tmp_path / "missing").load() == []


def test_load_cleans_up_damage(tmp_path: Path) -> None:
    directory = tmp_path / "tasks"
    TaskJournal(directory).add(_record())
    (directory / "half.tmp").write_text("{")
    (directory / "broken.json").write_text("{")
    (directory / "other.json").write_text('{"unknown": 1}')

    assert [r.task_id for r in TaskJournal(directory).load()] == ["t1"]
    assert [p.name for p in directory.iterdir()] == ["t1.json"]


def test_load_skips_files_that_cannot_be_read(tmp_path: Path, caplog) -> None:
    """One bad sector must not silence every notice."""
    TaskJournal(tmp_path).add(_record())
    (tmp_path / "bad.json").mkdir()  # Reading it is an OSError

    assert [r.task_id for r in TaskJournal(tmp_path).load()] == ["t1"]
    assert "Failed to read task record bad.json" in caplog.text


def test_disk_errors_do_not_fail_the_task(tmp_path: Path, caplog) -> None:
    journal = TaskJournal(tmp_path)
    with patch(
        "airut.gateway.service.task_journal.write_durably",
        side_effect=OSError("disk full"),
    ):
        journal.add(_record())
    with patch(
        "airut.gateway.service.task_journal.sync_directory",
        side_effect=OSError("I/O error"),
    ):
        journal.remove("t1")
    assert "disk full" in caplog.text
    assert "I/O error" in caplog.text
